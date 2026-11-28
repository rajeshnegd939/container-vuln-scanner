"""Writes scan results as JSON, HTML and a short Markdown summary."""
import html
import json
import re
from pathlib import Path

from scanner import SEVERITIES

COLORS = {"CRITICAL": "#b91c1c", "HIGH": "#ea580c", "MEDIUM": "#ca8a04", "LOW": "#2563eb", "UNKNOWN": "#6b7280"}


def safe_name(image):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", image)


def write_all(result, report_dir):
    out = Path(report_dir)
    out.mkdir(parents=True, exist_ok=True)
    # not Path.with_suffix(): "nginx_1.27" would lose ".27" and different tags would overwrite each other
    name = safe_name(result["image"])
    json_path = out / f"{name}.json"
    html_path = out / f"{name}.html"
    json_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    html_path.write_text(to_html(result), encoding="utf-8")
    return {"json": str(json_path), "html": str(html_path)}


def to_markdown(result):
    c = result["counts"]
    status = "PASSED" if result["passed"] else "FAILED"
    lines = [
        f"### Vulnerability scan: `{result['image']}` - **{status}**",
        "",
        f"Fail on: {', '.join(result['fail_on'])} | OS: {result['metadata'].get('os') or '-'}",
        "",
        "| " + " | ".join(SEVERITIES) + " | Excepted |",
        "|" + "---|" * (len(SEVERITIES) + 1),
        "| " + " | ".join(str(c[s]) for s in SEVERITIES) + f" | {len(result['excepted'])} |",
    ]
    if result.get("history"):
        h = result["history"]
        lines += ["", f"New: {len(h['new'])} | Resolved: {len(h['resolved'])} | Pending: {h['pending']}"]
    if result["blocking"]:
        lines += ["", "**Blocking vulnerabilities (top 15):**", "",
                  "| Severity | ID | Package | Installed | Fixed in |", "|---|---|---|---|---|"]
        for f in result["blocking"][:15]:
            lines.append(f"| {f['severity']} | {f['vuln_id']} | {f['package']} | {f['installed']} | {f['fixed'] or '-'} |")
    return "\n".join(lines) + "\n"


def _row(f):
    sev = f["severity"]
    link = f'<a href="{html.escape(f["url"])}">{html.escape(f["vuln_id"])}</a>' if f["url"] else html.escape(f["vuln_id"])
    return (f'<tr><td><span class="sev" style="background:{COLORS[sev]}">{sev}</span></td><td>{link}</td>'
            f'<td>{html.escape(f["package"])}</td><td>{html.escape(f["installed"])}</td>'
            f'<td>{html.escape(f["fixed"] or "-")}</td><td>{html.escape(f["title"])}</td></tr>')


def to_html(result):
    c = result["counts"]
    status = "PASSED" if result["passed"] else "FAILED"
    status_color = "#15803d" if result["passed"] else "#b91c1c"
    cards = "".join(
        f'<div class="card"><div class="n" style="color:{COLORS[s]}">{c[s]}</div><div>{s}</div></div>' for s in SEVERITIES
    ) + f'<div class="card"><div class="n">{len(result["excepted"])}</div><div>EXCEPTED</div></div>'
    rows = "".join(_row(f) for f in result["findings"]) or '<tr><td colspan="6">No vulnerabilities found</td></tr>'
    exc_rows = "".join(
        f"<tr><td>{html.escape(e['vuln_id'])}</td><td>{html.escape(e['package'])}</td><td>{e['severity']}</td>"
        f"<td>{html.escape(e['reason'])}</td><td>{html.escape(e['approved_by'])}</td><td>{e['expires'] or '-'}</td></tr>"
        for e in result["excepted"]
    ) or '<tr><td colspan="6">None</td></tr>'
    hist = ""
    if result.get("history"):
        h = result["history"]
        hist = (f"<p><b>Compared with the previous scan:</b> {len(h['new'])} new, "
                f"{len(h['resolved'])} resolved, {h['pending']} pending.</p>")
    warn = ""
    if result.get("expired_exceptions"):
        warn = ("<p class='warn'>Expired exceptions (no longer applied): "
                + ", ".join(html.escape(x) for x in result["expired_exceptions"]) + "</p>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Scan report - {html.escape(result['image'])}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#111}}
h1{{font-size:20px}} .status{{color:#fff;background:{status_color};padding:2px 10px;border-radius:4px}}
.cards{{display:flex;gap:12px;margin:16px 0}} .card{{border:1px solid #ddd;border-radius:6px;padding:10px 16px;text-align:center;min-width:80px}}
.card .n{{font-size:24px;font-weight:bold}}
table{{border-collapse:collapse;width:100%;font-size:13px;margin-bottom:24px}} th,td{{border:1px solid #ddd;padding:6px;text-align:left;vertical-align:top}}
th{{background:#f3f4f6}} .sev{{color:#fff;padding:1px 6px;border-radius:3px;font-size:11px}} .warn{{color:#b45309}}
</style></head><body>
<h1>{html.escape(result['image'])} <span class="status">{status}</span></h1>
<p>Scanned at {result['scanned_at']} with Trivy | OS: {html.escape(result['metadata'].get('os') or '-')} |
Build fails on: {', '.join(result['fail_on'])}</p>
<div class="cards">{cards}</div>
{hist}{warn}
<h2>Vulnerabilities ({len(result['findings'])})</h2>
<table><tr><th>Severity</th><th>ID</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Title</th></tr>{rows}</table>
<h2>Approved exceptions ({len(result['excepted'])})</h2>
<table><tr><th>ID</th><th>Package</th><th>Severity</th><th>Reason</th><th>Approved by</th><th>Expires</th></tr>{exc_rows}</table>
</body></html>"""
