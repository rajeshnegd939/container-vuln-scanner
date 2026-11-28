"""Slack notifications through an Incoming Webhook."""
import json
import time
import urllib.request

from scanner import SEVERITIES

ICONS = {"CRITICAL": ":rotating_light:", "HIGH": ":warning:", "MEDIUM": ":large_yellow_circle:",
         "LOW": ":large_blue_circle:", "UNKNOWN": ":grey_question:"}


def post(webhook_url, payload, retries=3):
    if not webhook_url:
        print("[scanner] SLACK_WEBHOOK_URL not set, skipping Slack message")
        return False
    data = json.dumps(payload).encode("utf-8")
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(webhook_url, data=data, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    return True
        except Exception as err:  # network errors should never fail the scan itself
            print(f"[scanner] Slack attempt {attempt}/{retries} failed: {err}")
        time.sleep(2 * attempt)
    return False


def scan_message(result, cfg, link=""):
    """One message per scan. The header and the @channel mention depend on the worst severity."""
    c = result["counts"]
    worst = next((s for s in SEVERITIES if c[s] > 0 and s != "UNKNOWN"), None)
    if result["passed"] and not cfg.slack_notify_on_pass:
        return None

    if not result["passed"]:
        header = f"{ICONS.get(worst, ':x:')} *Scan FAILED* for `{result['image']}`"
    else:
        header = f":white_check_mark: *Scan passed* for `{result['image']}`"
    mention = "<!channel> " if worst in cfg.slack_mention_on and not result["passed"] else ""
    counts_line = "  ".join(f"{ICONS[s]} {s}: *{c[s]}*" for s in SEVERITIES if s != "UNKNOWN")

    lines = [f"{mention}{header}", counts_line,
             f"Build fails on: {', '.join(result['fail_on'])} | approved exceptions: {len(result['excepted'])}"]
    if result.get("history"):
        h = result["history"]
        lines.append(f"New: {len(h['new'])} | Resolved: {len(h['resolved'])} | Pending: {h['pending']}")
    if result["blocking"]:
        lines.append("*Top blocking vulnerabilities:*")
        for f in result["blocking"][: cfg.slack_max_items]:
            fix = f"fixed in {f['fixed']}" if f["fixed"] else "no fix yet"
            lines.append(f"- {f['severity']} `{f['vuln_id']}` in `{f['package']}` {f['installed']} ({fix})")
    if result.get("expired_exceptions"):
        lines.append(f":hourglass: Expired exceptions: {', '.join(result['expired_exceptions'])}")
    if link:
        lines.append(f"<{link}|Open the build / report>")
    return {"text": "\n".join(lines)}


def summary_message(period, rows, expiring):
    title = f":bar_chart: *{period.capitalize()} vulnerability summary*"
    if not rows:
        return {"text": f"{title}\nNo scans in this period."}
    failed = sum(1 for r in rows if not r["passed"])
    lines = [title, f"Images scanned: *{len(rows)}* | currently failing: *{failed}*", ""]
    for r in sorted(rows, key=lambda r: (r["passed"], -r["counts"]["CRITICAL"], -r["counts"]["HIGH"])):
        icon = ":white_check_mark:" if r["passed"] else ":x:"
        c = r["counts"]
        lines.append(f"{icon} `{r['image']}` C:{c['CRITICAL']} H:{c['HIGH']} M:{c['MEDIUM']} "
                     f"| new {r['new']}, resolved {r['resolved']}, pending {r['pending']} | scans {r['scans']}")
    if expiring:
        lines += ["", ":hourglass: Exceptions expiring in the next 14 days: "
                  + ", ".join(f"{e.vuln_id} ({e.expires})" for e in expiring)]
    return {"text": "\n".join(lines)}
