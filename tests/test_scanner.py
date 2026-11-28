import datetime as dt
import json

from scanner import cli, config, exceptions, metrics, notify, report, trivy
from scanner.history import History


def test_parse_dedupes_and_sorts(trivy_report):
    findings = trivy.parse(trivy_report)
    assert [f.vuln_id for f in findings] == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004"]
    assert trivy.count_by_severity(findings) == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "UNKNOWN": 0}
    assert trivy.image_metadata(trivy_report)["os"] == "debian 10.13"


def test_exception_applies_until_it_expires(tmp_path, trivy_report):
    f = tmp_path / "exc.yaml"
    f.write_text(
        "exceptions:\n"
        "  - {id: CVE-2024-0001, image: 'demo:*', package: openssl, reason: not reachable, approved_by: sec, expires: 2026-12-31}\n"
        "  - {id: CVE-2024-0002, reason: old, approved_by: sec, expires: 2020-01-01}\n",
        encoding="utf-8")
    rules = exceptions.load(f)
    findings = trivy.parse(trivy_report)
    active, excepted, expired = exceptions.apply(findings, "demo:1.0", rules, today=dt.date(2026, 6, 1))
    assert [e[0].vuln_id for e in excepted] == ["CVE-2024-0001"]
    assert "CVE-2024-0002" in [a.vuln_id for a in active]          # expired exception -> still active
    assert [r.vuln_id for r in expired] == ["CVE-2024-0002"]
    # other image name does not match the glob
    active, excepted, _ = exceptions.apply(findings, "other:1.0", rules, today=dt.date(2026, 6, 1))
    assert excepted == []


def test_exception_requires_reason(tmp_path):
    f = tmp_path / "exc.yaml"
    f.write_text("exceptions:\n  - {id: CVE-1}\n", encoding="utf-8")
    try:
        exceptions.load(f)
        assert False, "should fail"
    except ValueError:
        pass


def test_history_new_resolved_pending(tmp_path, trivy_report):
    h = History(str(tmp_path / "h.db"))
    findings = trivy.parse(trivy_report)
    first = h.record("demo:1.0", findings, 0, trivy.count_by_severity(findings), False)
    assert len(first["new"]) == 4 and first["resolved"] == [] and first["pending"] == 4
    fixed = [f for f in findings if f.vuln_id != "CVE-2024-0001"]
    second = h.record("demo:1.0", fixed, 0, trivy.count_by_severity(fixed), True)
    assert second["new"] == [] and [r["vuln_id"] for r in second["resolved"]] == ["CVE-2024-0001"]
    assert second["pending"] == 3
    rows = h.summary(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
    assert rows[0]["image"] == "demo:1.0" and rows[0]["resolved"] == 1 and rows[0]["scans"] == 2
    h.close()


def _cfg(tmp_path, fail_on):
    cfg = config.Config(fail_on=fail_on, exceptions_file=str(tmp_path / "none.yaml"),
                        report_dir=str(tmp_path / "reports"), history_db=str(tmp_path / "h.db"))
    return cfg


def test_policy_blocks_on_threshold(tmp_path, monkeypatch, trivy_report):
    monkeypatch.setattr(trivy, "run_trivy", lambda *a, **k: trivy_report)
    blocked = cli.scan_image("demo:1.0", _cfg(tmp_path, ["CRITICAL", "HIGH"]), send_slack=False)
    assert not blocked["passed"] and len(blocked["blocking"]) == 2
    only_low = trivy_report.copy()
    only_low["Results"] = [trivy_report["Results"][1]]
    monkeypatch.setattr(trivy, "run_trivy", lambda *a, **k: only_low)
    ok = cli.scan_image("demo:2.0", _cfg(tmp_path, ["CRITICAL", "HIGH"]), send_slack=False)
    assert ok["passed"]
    # reports are written
    data = json.loads((tmp_path / "reports" / "demo_2.0.json").read_text(encoding="utf-8"))
    assert data["counts"]["LOW"] == 1
    assert "demo:2.0" in (tmp_path / "reports" / "demo_2.0.html").read_text(encoding="utf-8")


def test_cli_exit_codes(tmp_path, monkeypatch, trivy_report):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(trivy, "run_trivy", lambda *a, **k: trivy_report)
    assert cli.main(["scan", "demo:1.0", "--no-slack"]) == cli.EXIT_BLOCKED
    assert cli.main(["scan", "demo:1.0", "--no-slack", "--fail-on", "CRITICAL"]) == cli.EXIT_BLOCKED

    def boom(*a, **k):
        raise trivy.ScanError("registry unreachable")
    monkeypatch.setattr(trivy, "run_trivy", boom)
    assert cli.main(["scan", "demo:1.0", "--no-slack"]) == cli.EXIT_ERROR


def test_slack_message_mentions_channel_on_critical(tmp_path, monkeypatch, trivy_report):
    monkeypatch.setattr(trivy, "run_trivy", lambda *a, **k: trivy_report)
    cfg = _cfg(tmp_path, ["CRITICAL", "HIGH"])
    result = cli.scan_image("demo:1.0", cfg, send_slack=False)
    msg = notify.scan_message(result, cfg)["text"]
    assert msg.startswith("<!channel>") and "CVE-2024-0001" in msg
    cfg.slack_notify_on_pass = False
    result["passed"] = True
    assert notify.scan_message(result, cfg) is None


def test_metrics_render(tmp_path, monkeypatch, trivy_report):
    monkeypatch.setattr(trivy, "run_trivy", lambda *a, **k: trivy_report)
    result = cli.scan_image("demo:1.0", _cfg(tmp_path, ["CRITICAL"]), send_slack=False)
    text = metrics.render(result)
    assert 'vuln_scan_vulnerabilities{severity="CRITICAL",status="active"} 1' in text
    assert "vuln_scan_passed 0" in text
    assert report.safe_name("ghcr.io/org/app:1.0") == "ghcr.io_org_app_1.0"
