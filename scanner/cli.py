"""Command line entry point.

  python -m scanner scan IMAGE            scan one image (exit 1 if blocked by policy)
  python -m scanner rescan --images-file  scan a list of images (scheduled rescans)
  python -m scanner summary --period daily|weekly
  python -m scanner exceptions            list exceptions, warn about expired/expiring ones
"""
import argparse
import datetime as dt
import os
import sys

from scanner import SEVERITIES, config, exceptions, metrics, notify, report, trivy
from scanner.history import History

EXIT_PASS, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2


def scan_image(image, cfg, use_history=True, send_slack=True, link=""):
    raw = trivy.run_trivy(image, retries=cfg.trivy_retries, timeout=cfg.trivy_timeout,
                          ignore_unfixed=cfg.ignore_unfixed)
    findings = trivy.parse(raw)
    rules = exceptions.load(cfg.exceptions_file)
    active, excepted, expired = exceptions.apply(findings, image, rules)
    counts = trivy.count_by_severity(active)
    blocking = [f for f in active if f.severity in cfg.fail_on]
    passed = not blocking
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    result = {
        "image": image,
        "scanned_at": now.isoformat(),
        "scanned_at_epoch": int(now.timestamp()),
        "passed": passed,
        "fail_on": cfg.fail_on,
        "counts": counts,
        "metadata": trivy.image_metadata(raw),
        "findings": [f.to_dict() for f in active],
        "blocking": [f.to_dict() for f in blocking],
        "excepted": [{**f.to_dict(), "reason": r.reason, "approved_by": r.approved_by,
                      "expires": r.expires.isoformat() if r.expires else None} for f, r in excepted],
        "expired_exceptions": [r.vuln_id for r in expired],
    }

    if use_history:
        hist = History(cfg.history_db)
        try:
            h = hist.record(image, active, len(excepted), counts, passed)
        finally:
            hist.close()
        result["history"] = {"new": [f.to_dict() for f in h["new"]], "resolved": h["resolved"],
                             "pending": h["pending"]}

    paths = report.write_all(result, cfg.report_dir)
    md = report.to_markdown(result)
    print(md)
    print(f"[scanner] reports: {paths['html']} , {paths['json']}")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)
    if metrics.push(cfg.pushgateway_url, result):
        print(f"[scanner] metrics pushed to {cfg.pushgateway_url}")
    if send_slack:
        msg = notify.scan_message(result, cfg, link=link)
        if msg and notify.post(cfg.slack_webhook_url, msg):
            print("[scanner] Slack notification sent")
    return result


def cmd_scan(args, cfg):
    try:
        result = scan_image(args.image, cfg, use_history=not args.no_history,
                            send_slack=not args.no_slack, link=args.link or os.getenv("BUILD_URL", ""))
    except trivy.ScanError as err:
        print(f"[scanner] ERROR: {err}", file=sys.stderr)
        notify.post(cfg.slack_webhook_url, {"text": f":x: Scan ERROR for `{args.image}`: {err}"})
        return EXIT_ERROR
    if result["passed"]:
        print(f"[scanner] PASSED: no {'/'.join(cfg.fail_on)} vulnerabilities in {args.image}")
        return EXIT_PASS
    print(f"[scanner] BLOCKED: {len(result['blocking'])} {'/'.join(cfg.fail_on)} vulnerabilities in {args.image}")
    return EXIT_BLOCKED


def cmd_rescan(args, cfg):
    images = [l.strip() for l in open(args.images_file, encoding="utf-8")
              if l.strip() and not l.strip().startswith("#")]
    worst = EXIT_PASS
    for image in images:
        print(f"\n===== rescan {image} =====")
        try:
            r = scan_image(image, cfg, send_slack=not args.no_slack)
            worst = max(worst, EXIT_PASS if r["passed"] else EXIT_BLOCKED)
        except trivy.ScanError as err:
            print(f"[scanner] ERROR scanning {image}: {err}", file=sys.stderr)
            worst = EXIT_ERROR
    return worst if args.strict else EXIT_PASS


def cmd_summary(args, cfg):
    days = 1 if args.period == "daily" else 7
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
    hist = History(cfg.history_db)
    try:
        rows = hist.summary(since)
    finally:
        hist.close()
    expiring = exceptions.expiring_soon(exceptions.load(cfg.exceptions_file))
    msg = notify.summary_message(args.period, rows, expiring)
    print(msg["text"])
    if not args.no_slack:
        notify.post(cfg.slack_webhook_url, msg)
    return EXIT_PASS


def cmd_exceptions(args, cfg):
    rules = exceptions.load(cfg.exceptions_file)
    today = dt.date.today()
    for r in rules:
        state = "EXPIRED" if r.expired(today) else "active"
        print(f"{r.vuln_id:22} image={r.image:30} pkg={r.package or '*':15} expires={r.expires} [{state}] - {r.reason}")
    soon = exceptions.expiring_soon(rules)
    if soon:
        print("Expiring within 14 days: " + ", ".join(r.vuln_id for r in soon))
    return EXIT_PASS


def main(argv=None):
    p = argparse.ArgumentParser(prog="scanner", description="Container image vulnerability scanner (Trivy)")
    p.add_argument("--config", default=os.getenv("SCANNER_CONFIG", "config/scanner.yaml"))
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one image")
    s.add_argument("image")
    s.add_argument("--fail-on", help=f"comma separated, from {SEVERITIES}")
    s.add_argument("--no-history", action="store_true")
    s.add_argument("--no-slack", action="store_true")
    s.add_argument("--link", help="URL added to the Slack message (build or report)")

    r = sub.add_parser("rescan", help="scan every image in a file")
    r.add_argument("--images-file", default="config/images.txt")
    r.add_argument("--no-slack", action="store_true")
    r.add_argument("--strict", action="store_true", help="non-zero exit if any image is blocked")

    m = sub.add_parser("summary", help="send a daily or weekly summary")
    m.add_argument("--period", choices=["daily", "weekly"], default="daily")
    m.add_argument("--no-slack", action="store_true")

    sub.add_parser("exceptions", help="list exceptions and their expiry")

    args = p.parse_args(argv)
    cfg = config.load(args.config)
    if getattr(args, "fail_on", None):
        cfg.fail_on = [s.strip().upper() for s in args.fail_on.split(",")]

    handlers = {"scan": cmd_scan, "rescan": cmd_rescan, "summary": cmd_summary, "exceptions": cmd_exceptions}
    return handlers[args.cmd](args, cfg)
