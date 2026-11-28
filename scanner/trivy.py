"""Runs Trivy and turns its JSON output into a list of findings."""
import json
import subprocess
import time
from dataclasses import asdict, dataclass

from scanner import SEVERITIES


class ScanError(Exception):
    pass


@dataclass(frozen=True)
class Finding:
    vuln_id: str
    package: str
    installed: str
    fixed: str
    severity: str
    title: str
    url: str
    target: str

    @property
    def key(self):
        return f"{self.vuln_id}|{self.package}"

    def to_dict(self):
        return asdict(self)


def run_trivy(image, retries=3, timeout=900, ignore_unfixed=False, backoff=10):
    """Scan an image. Retries on failure (network, vulnerability DB download)."""
    cmd = ["trivy", "image", "--scanners", "vuln", "--format", "json", "--quiet"]
    if ignore_unfixed:
        cmd.append("--ignore-unfixed")
    cmd.append(image)

    last_error = ""
    for attempt in range(1, retries + 1):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError as err:
            raise ScanError("trivy is not installed or not on PATH") from err
        except subprocess.TimeoutExpired:
            last_error = f"trivy timed out after {timeout}s"
        else:
            if proc.returncode == 0:
                try:
                    return json.loads(proc.stdout)
                except json.JSONDecodeError as err:
                    last_error = f"trivy returned invalid JSON: {err}"
            else:
                last_error = proc.stderr.strip()[-800:] or f"exit code {proc.returncode}"
        if attempt < retries:
            wait = backoff * attempt
            print(f"[scanner] trivy attempt {attempt}/{retries} failed, retrying in {wait}s: {last_error}")
            time.sleep(wait)
    raise ScanError(f"trivy failed after {retries} attempts: {last_error}")


def parse(report):
    """Return a de-duplicated list of findings from a Trivy JSON report."""
    findings = {}
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            severity = (v.get("Severity") or "UNKNOWN").upper()
            if severity not in SEVERITIES:
                severity = "UNKNOWN"
            f = Finding(
                vuln_id=v.get("VulnerabilityID", ""),
                package=v.get("PkgName", ""),
                installed=v.get("InstalledVersion", ""),
                fixed=v.get("FixedVersion", "") or "",
                severity=severity,
                title=(v.get("Title") or v.get("Description") or "")[:200],
                url=v.get("PrimaryURL", "") or "",
                target=result.get("Target", ""),
            )
            findings.setdefault(f.key, f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings.values(), key=lambda f: (order[f.severity], f.vuln_id, f.package))


def image_metadata(report):
    meta = report.get("Metadata") or {}
    os_info = meta.get("OS") or {}
    return {
        "os": f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip(),
        "image_id": meta.get("ImageID", ""),
        "digests": meta.get("RepoDigests") or [],
    }


def count_by_severity(findings):
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return counts
