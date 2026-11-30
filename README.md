# Container Image Vulnerability Scanner

Scans Docker images with [Trivy](https://github.com/aquasecurity/trivy) against the public CVE databases, fails CI/CD pipelines when an image has vulnerabilities above a configurable severity, and reports the results as HTML/JSON reports, Slack alerts and a Grafana dashboard.

It is wired into both **GitHub Actions** and **Jenkins**, and is used here to scan the five services of [StreamingApp](https://github.com/rajeshnegd939/StreamingApp) (frontend, auth, streaming, admin, chat) plus a small sample app.

![architecture](docs/architecture.png)

## Contents

- [Features](#features)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Using the scanner](#using-the-scanner)
- [Configuration](#configuration)
- [CI/CD integration](#cicd-integration)
- [Exceptions workflow](#exceptions-workflow)
- [Reports](#reports)
- [Notifications](#notifications)
- [Dashboard and alerting](#dashboard-and-alerting)
- [Results](#results)
- [Testing](#testing)
- [Cost optimization](#cost-optimization)
- [Troubleshooting](#troubleshooting)
- [Sprint mapping](#sprint-mapping)

## Features

| Requirement | How it is done |
|---|---|
| Scan images against the CVE database | Trivy 0.76.2 (checksum verified at install), JSON output parsed and de-duplicated by CVE + package |
| Fail the pipeline above a threshold | `FAIL_ON` (default `CRITICAL,HIGH`), exit code 0 pass / 1 blocked / 2 scan error |
| Configurable per environment | `config/scanner.yaml` + environment variables, workflow/job parameters |
| Reports | JSON + HTML per image, Markdown job summary in GitHub Actions, HTML publisher in Jenkins |
| Slack alerts by severity | Alert per blocked image, `@channel` only when CRITICAL is found, daily and weekly summaries |
| Dashboard with trends | Prometheus + Grafana: by severity over time, new / resolved / pending, pass/fail history |
| Filters | Grafana variables for image and severity, plus the time picker for date range |
| Approved exceptions | `config/exceptions.yaml` with reason, approver and expiry date; expired ones stop applying |
| Rescans | Daily rescan of shipped images (GitHub Actions + Jenkins), weekly StreamingApp scan |
| Error handling | Trivy retried 3 times with backoff, Slack/Pushgateway failures logged but never break the scan, scan errors fail the build instead of passing silently |
| Deployment script | `scripts/setup.sh` / `scripts/setup.ps1` bring up the whole stack with one command |

## Repository layout

```
scanner/                 Python package (python -m scanner)
  cli.py                 scan / rescan / summary / exceptions commands
  trivy.py               runs Trivy with retries, parses findings
  exceptions.py          approved exceptions with expiry
  history.py             SQLite history: new / resolved / pending
  report.py              JSON, HTML, Markdown reports
  notify.py              Slack messages
  metrics.py             Prometheus Pushgateway metrics
config/                  scanner.yaml, exceptions.yaml, images.txt (rescan list)
sample-app/              tiny Python app: secure Dockerfile and a vulnerable one for demos
.github/                 workflows + composite action that installs Trivy and caches its DB
Jenkinsfile              main scan pipeline
jenkins/                 Jenkins image, JCasC config, rescan and summary pipelines
monitoring/              Pushgateway, Prometheus (+ alert rules), Alertmanager, Grafana
scripts/                 one-command setup for Linux/macOS and Windows
tests/                   pytest unit tests
docs/                    architecture diagram and screenshots
```

## Quick start

Requirements: Docker (Docker Desktop on Windows/macOS), git, about 4 GB free RAM.

```bash
git clone https://github.com/rajeshnegd939/container-vuln-scanner.git
cd container-vuln-scanner
./scripts/setup.sh                 # Windows: powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
```

The script asks for a Slack incoming webhook URL once (leave it empty to skip Slack), generates the Grafana and Jenkins admin passwords into `secrets/` (git-ignored), builds the scanner image and starts:

| Service | URL |
|---|---|
| Grafana | http://localhost:3000 (dashboard "Container Image Vulnerabilities", anonymous read-only) |
| Prometheus | http://localhost:9090 |
| Alertmanager | http://localhost:9093 |
| Pushgateway | http://localhost:9091 |
| Jenkins | http://localhost:8080 (user `admin`, password in `secrets/jenkins-admin-password`) |

All ports are bound to `127.0.0.1` only. Stop everything with `./scripts/setup.sh --down` (data volumes are kept).

## Using the scanner

With the Docker image (no Python needed):

```bash
docker run --rm --network vuln-net \
  -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/cache -v "$PWD/reports:/app/reports" \
  -e PUSHGATEWAY_URL=http://pushgateway:9091 \
  vuln-scanner:local scan nginx:1.27-alpine
```

Or locally with Python 3.10+ and Trivy on the PATH:

```bash
pip install -r requirements.txt
python -m scanner scan my-image:1.0                    # scan one image
python -m scanner scan my-image:1.0 --fail-on CRITICAL # stricter/looser threshold for this run
python -m scanner rescan --images-file config/images.txt
python -m scanner summary --period weekly
python -m scanner exceptions                           # list exceptions and their expiry
```

| Command | Options |
|---|---|
| `scan IMAGE` | `--fail-on`, `--no-history`, `--no-slack`, `--link URL` (added to the Slack message) |
| `rescan` | `--images-file`, `--no-slack`, `--strict` (non-zero exit if any image is blocked) |
| `summary` | `--period daily\|weekly`, `--no-slack` |
| `exceptions` | lists every exception with days left |

Exit codes: `0` passed, `1` blocked by policy, `2` scan error after retries.

## Configuration

`config/scanner.yaml` holds the defaults. Environment variables override it so each pipeline/environment can use its own values:

| Variable | Default | Meaning |
|---|---|---|
| `FAIL_ON` | `CRITICAL,HIGH` | severities that fail the build |
| `IGNORE_UNFIXED` | `false` | skip vulnerabilities without a fixed version |
| `EXCEPTIONS_FILE` | `config/exceptions.yaml` | approved exceptions |
| `HISTORY_DB` | `data/history.db` | SQLite history file |
| `REPORT_DIR` | `reports` | where JSON/HTML reports go |
| `PUSHGATEWAY_URL` | empty (disabled) | Prometheus Pushgateway |
| `SLACK_WEBHOOK_URL` / `SLACK_WEBHOOK_FILE` | empty (disabled) | Slack incoming webhook, from a secret or a mounted file |
| `SCANNER_CONFIG` | `config/scanner.yaml` | alternative config file |

The YAML also sets Trivy retries/timeout, whether to notify Slack on passing scans, which severities get an `@channel` mention and how many findings are listed in a Slack message.

The webhook is never stored in the repo: GitHub Actions reads it from the `SLACK_WEBHOOK_URL` repository secret, Jenkins and Alertmanager read it from the git-ignored `secrets/slack-webhook.txt` mounted as a file.

## CI/CD integration

### GitHub Actions

| Workflow | Trigger | What it does |
|---|---|---|
| `ci.yml` | push / PR to `main`, manual | unit tests, builds `sample-app`, scans it and fails on `FAIL_ON`; manual run can pick the threshold and the vulnerable Dockerfile |
| `scan-streamingapp.yml` | manual, every Monday | matrix job that clones StreamingApp, builds each of the 5 services and scans them in parallel (`fail-fast: false`) |
| `scheduled-rescan.yml` | daily, manual | rescans the images in `config/images.txt` to catch newly published CVEs |

The composite action `.github/actions/setup-scanner` installs Python, Trivy (checksum verified) and caches the Trivy vulnerability DB with `actions/cache`, so runs do not download the ~80 MB DB every time. Each run uploads the reports as an artifact and writes a Markdown summary to the job page.

### Jenkins

Jenkins runs in Docker with everything configured as code (`jenkins/casc.yaml` + Job DSL), so there is no manual setup:

| Job | Trigger | Pipeline |
|---|---|---|
| `scan-pipeline` | polls the repo every 5 min, manual with parameters | `Jenkinsfile`: unit tests → build sample-app + 5 StreamingApp images → scan each → quality gate |
| `nightly-rescan` | daily ~02:00 | `jenkins/Jenkinsfile.rescan` |
| `daily-summary` / `weekly-summary` | daily 09:00 / Monday 09:00 | `jenkins/Jenkinsfile.summary` |

`scan-pipeline` parameters: `FAIL_ON`, `IGNORE_UNFIXED`, `TARGET_REPO`. Blocked images mark the scan stage unstable and the quality gate fails the build, so all images are scanned and reported before the build stops. Reports are archived and published with the HTML Publisher plugin; test results with JUnit.

## Exceptions workflow

Sometimes a vulnerability cannot be fixed right away (no patched version yet, or the vulnerable code path is not used). Such cases go into `config/exceptions.yaml` through a pull request, so the approval is reviewed and stays in git history:

```yaml
exceptions:
  - id: CVE-2023-45853
    image: "sample-app:*"          # glob, "*" = every image
    package: zlib1g                # optional, limits the exception to one package
    reason: MiniZip API is not used by the app
    approved_by: Security team (ticket SEC-101)
    expires: 2026-12-31            # required review date
```

- `reason` and `approved_by` are mandatory; the scanner refuses to load an exception without them.
- Excepted findings are shown separately in the reports and metrics, they do not count towards the gate.
- After `expires` the exception is ignored, the finding blocks again and the report lists it as expired.
- The daily and weekly summaries list exceptions that expire in the next 14 days.

`config/exceptions.demo.yaml` shows this with the vulnerable sample image:

```bash
EXCEPTIONS_FILE=config/exceptions.demo.yaml FAIL_ON=CRITICAL python -m scanner scan sample-app:vulnerable
# PASSED - both CRITICAL findings are covered by approved exceptions; CVE-2018-12886 is reported as expired
```

## Reports

Every scan writes `reports/<image>.json` (machine readable, full findings, history and metadata) and `reports/<image>.html` (counts per severity, blocking findings, excepted findings, expired exceptions and comparison with the previous scan). In GitHub Actions the same summary is shown on the run page.

![HTML report](docs/screenshots/html-report.png)

## Notifications

- **Per scan**: a Slack message for every blocked image with counts per severity, the top findings and a link to the build. `@channel` is added only when CRITICAL vulnerabilities are present; passing scans are quiet unless `notify_on_pass` is enabled.
- **Daily / weekly summary**: images scanned, how many are failing, new and resolved findings in the period and exceptions about to expire.
- **Alertmanager**: Prometheus alerts (CRITICAL present, more than 5 HIGH, image not rescanned for 2 days) are routed to Slack, critical and warning separately, with repeat intervals so the channel is not spammed.
- **Scan errors**: if Trivy still fails after the retries (for example the registry is unreachable), a "Scan ERROR" message is sent and the pipeline fails with exit code 2.

Scan alert from the daily rescan - only HIGH findings, so no `@channel` mention (CRITICAL ones get it):

![Slack scan alert](docs/screenshots/slack-scan-failed.png)

Daily summary (the last line is a scan error notification for an image whose registry was unreachable):

![Slack daily summary](docs/screenshots/slack-summary.png)

Alertmanager - critical route with `@channel`:

![Slack critical alerts](docs/screenshots/slack-alertmanager-critical.png)

Alertmanager - warning route (more than 5 HIGH):

![Slack warning alert](docs/screenshots/slack-alertmanager-warning.png)

## Dashboard and alerting

Each scan pushes metrics to the Pushgateway (one group per image), Prometheus scrapes them and keeps 90 days of history, and Grafana shows them on a provisioned dashboard:

- active CRITICAL / HIGH, images failing and passing, approved exceptions
- active vulnerabilities over time by severity
- found (new), resolved and pending per scan
- latest scan per image and policy result
- pass/fail history per image

Filters: **Image** and **Severity** variables at the top, and the time picker for the date range.

![Grafana dashboard](docs/screenshots/grafana-dashboard.png)

Filtered to `streamingapp-frontend:b2` and CRITICAL + HIGH:

![Grafana filtered](docs/screenshots/grafana-filtered.png)

Metrics:

| Metric | Labels |
|---|---|
| `vuln_scan_vulnerabilities` | `image`, `severity`, `status` (active / excepted) |
| `vuln_scan_new`, `vuln_scan_resolved`, `vuln_scan_pending` | `image` |
| `vuln_scan_passed` | `image` (1 / 0) |
| `vuln_scan_last_run_timestamp_seconds` | `image` |

![Prometheus alerts](docs/screenshots/prometheus-alerts.png)

## Results

StreamingApp (current `main`, scanned with `FAIL_ON=CRITICAL,HIGH`):

| Image | CRITICAL | HIGH | MEDIUM | LOW | Result |
|---|---|---|---|---|---|
| streamingapp-frontend | 3 | 72 | 109 | 49 | blocked |
| streamingapp-auth | 4 | 46 | 61 | 46 | blocked |
| streamingapp-streaming | 5 | 42 | 45 | 48 | blocked |
| streamingapp-admin | 4 | 47 | 47 | 44 | blocked |
| streamingapp-chat | 3 | 40 | 46 | 41 | blocked |

All five services are blocked, mostly because of old base images and outdated npm dependencies. Moving to current `node:*-alpine` base images and running `npm audit fix` / dependency updates would remove most of them; anything left that is not exploitable in this app can go through the exceptions process.

Sample app, before and after fixing the Dockerfile:

| Image | Base | CRITICAL | HIGH | Result |
|---|---|---|---|---|
| sample-app:vulnerable | python:3.8-slim-buster | 2 | 44 | blocked |
| sample-app:secure | python:3.13-alpine, pip/setuptools removed, non-root user | 0 | 0 | passed |

When the secure build replaced the vulnerable one, the history showed the fixed findings as resolved.

Pipelines:

| | |
|---|---|
| GitHub Actions runs | ![runs](docs/screenshots/gha-runs.png) |
| StreamingApp matrix (all blocked) | ![matrix](docs/screenshots/gha-streamingapp-matrix.png) |
| Vulnerable sample blocked | ![blocked](docs/screenshots/gha-vulnerable-blocked.png) |
| CI passing | ![ci](docs/screenshots/gha-ci-pass.png) |
| Jenkins jobs | ![jenkins](docs/screenshots/jenkins-jobs.png) |
| Jenkins stage view | ![stages](docs/screenshots/jenkins-stage-view.png) |
| Jenkins console | ![console](docs/screenshots/jenkins-console.png) |
| Jenkins unit tests | ![tests](docs/screenshots/jenkins-tests.png) |
| Jenkins published reports (one tab per image; Jenkins strips the report CSS by default) | ![reports](docs/screenshots/jenkins-html-report.png) |
| Alertmanager | ![alertmanager](docs/screenshots/alertmanager.png) |

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The unit tests cover parsing and de-duplication, exceptions (matching, expiry, required fields), history (new / resolved), the policy threshold and report files, CLI exit codes, Slack message mentions and the metrics format. They run in both CI systems before any image is scanned.

End-to-end checks that were run:

- vulnerable image is blocked and secure image passes (GitHub Actions and Jenkins)
- exceptions demo: passes with `FAIL_ON=CRITICAL`, still blocked with `CRITICAL,HIGH`, expired exception reported
- StreamingApp matrix scan in GitHub Actions and the full Jenkins pipeline
- Slack alerts, daily/weekly summaries and Alertmanager alerts received in Slack
- Grafana filters by image and severity

## Cost optimization

The whole project costs **nothing to run**:

- No cloud infrastructure. Jenkins and the monitoring stack run in Docker on a laptop; CI uses the GitHub Actions free minutes (public repo).
- The Trivy DB is cached (`actions/cache` in GitHub Actions, a Docker volume locally), saving ~80 MB of download and about a minute per run.
- Only vulnerability scanning is enabled (`--scanners vuln`), which is much faster than also scanning for secrets and misconfigurations.
- Memory limits on the monitoring containers (Pushgateway 64 MB, Alertmanager 64 MB, Prometheus 256 MB, Grafana 256 MB) and `-Xmx512m` for Jenkins keep the stack small enough for an 8 GB machine.
- Metrics are pushed once per scan instead of running exporters, and Prometheus retention is limited to 90 days.
- `docker image prune` runs after every Jenkins build so built images do not fill the disk.
- Slack incoming webhooks and Grafana OSS are free.

If this had to run in the cloud, a single small VM (for example 2 vCPU / 4 GB) for Jenkins + monitoring would be enough, and it could be stopped outside working hours since CI scans also run on GitHub.

## Troubleshooting

| Problem | Fix |
|---|---|
| `Cannot connect to the Docker daemon` from Jenkins | Docker Desktop must be running; the Jenkins container uses the host socket (`/var/run/docker.sock`) |
| First Trivy run is slow | it downloads the vulnerability DB once; later runs use the cache |
| Scan exits with code 2 | Trivy failed 3 times - usually network/DB download problems or an image that does not exist; check the log lines starting with `[scanner]` |
| No Slack messages | check `secrets/slack-webhook.txt` (or the `SLACK_WEBHOOK_URL` secret in GitHub); blocked images notify, passing ones only if `notify_on_pass: true` |
| Grafana shows no data | run a scan with `PUSHGATEWAY_URL` set, then check http://localhost:9091 and the Prometheus target page |
| Image removed but still on the dashboard | delete its group in the Pushgateway UI (or `curl -X DELETE`) |
| Jenkins first build ignores parameters | normal for the first run of a parameterized pipeline; defaults are used |

## Sprint mapping

| Sprint | Delivered |
|---|---|
| 1. Scanner core | Trivy wrapper, parsing, policy, exit codes, config + env overrides |
| 2. CI/CD | GitHub Actions workflows and composite action, Jenkins pipelines configured as code |
| 3. Reports and notifications | JSON/HTML/Markdown reports, Slack alerts by severity, daily/weekly summaries |
| 4. Dashboard | Pushgateway metrics, Prometheus rules, Alertmanager, Grafana dashboard with filters |
| 5. Exceptions and rescans | approved exceptions with expiry, history of new/resolved/pending, scheduled rescans, retries |
| 6. Docs, deployment, testing | this README, architecture diagram, setup scripts, unit tests and end-to-end runs |
