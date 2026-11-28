import pytest


def vuln(vid, pkg, sev, fixed="1.1", installed="1.0"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": installed, "FixedVersion": fixed,
            "Severity": sev, "Title": f"{vid} in {pkg}", "PrimaryURL": f"https://avd.aquasec.com/nvd/{vid.lower()}"}


@pytest.fixture
def trivy_report():
    return {
        "SchemaVersion": 2,
        "ArtifactName": "demo:1.0",
        "Metadata": {"OS": {"Family": "debian", "Name": "10.13"}, "ImageID": "sha256:abc"},
        "Results": [
            {"Target": "demo:1.0 (debian 10.13)", "Vulnerabilities": [
                vuln("CVE-2024-0001", "openssl", "CRITICAL"),
                vuln("CVE-2024-0002", "zlib", "HIGH"),
                vuln("CVE-2024-0003", "curl", "MEDIUM", fixed=""),
                vuln("CVE-2024-0001", "openssl", "CRITICAL"),  # duplicate
            ]},
            {"Target": "Python", "Vulnerabilities": [vuln("CVE-2024-0004", "requests", "LOW")]},
            {"Target": "Node", "Vulnerabilities": None},
        ],
    }
