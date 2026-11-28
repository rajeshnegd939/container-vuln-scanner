"""Pushes scan metrics to a Prometheus Pushgateway so Grafana can show trends."""
import base64
import urllib.request

from scanner import SEVERITIES


def _b64(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def render(result):
    c = result["counts"]
    exc = {s: 0 for s in SEVERITIES}
    for e in result["excepted"]:
        exc[e["severity"]] += 1
    h = result.get("history") or {"new": [], "resolved": [], "pending": len(result["findings"])}
    lines = [
        "# HELP vuln_scan_vulnerabilities Vulnerabilities in the image by severity and status",
        "# TYPE vuln_scan_vulnerabilities gauge",
    ]
    for s in SEVERITIES:
        lines.append(f'vuln_scan_vulnerabilities{{severity="{s}",status="active"}} {c[s]}')
        lines.append(f'vuln_scan_vulnerabilities{{severity="{s}",status="excepted"}} {exc[s]}')
    lines += [
        "# TYPE vuln_scan_new gauge", f"vuln_scan_new {len(h['new'])}",
        "# TYPE vuln_scan_resolved gauge", f"vuln_scan_resolved {len(h['resolved'])}",
        "# TYPE vuln_scan_pending gauge", f"vuln_scan_pending {h['pending']}",
        "# TYPE vuln_scan_passed gauge", f"vuln_scan_passed {1 if result['passed'] else 0}",
        "# TYPE vuln_scan_last_run_timestamp_seconds gauge",
        f"vuln_scan_last_run_timestamp_seconds {result['scanned_at_epoch']}",
    ]
    return "\n".join(lines) + "\n"


def push(pushgateway_url, result):
    if not pushgateway_url:
        return False
    # image names contain '/' and ':', so the label value is sent base64 encoded
    url = f"{pushgateway_url.rstrip('/')}/metrics/job/vuln_scanner/image@base64/{_b64(result['image'])}"
    req = urllib.request.Request(url, data=render(result).encode(), method="PUT",
                                 headers={"Content-Type": "text/plain; version=0.0.4"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status in (200, 202)
    except Exception as err:
        print(f"[scanner] could not push metrics to {pushgateway_url}: {err}")
        return False
