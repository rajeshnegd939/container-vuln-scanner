#!/usr/bin/env bash
# One-command local setup: scanner image, monitoring stack (Prometheus, Pushgateway, Alertmanager, Grafana) and Jenkins.
# Usage: ./scripts/setup.sh            (asks for the Slack webhook the first time)
#        ./scripts/setup.sh --down     (stop everything, keep data)
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--down" ]; then
  docker compose -f jenkins/docker-compose.yml down
  docker compose -f monitoring/docker-compose.yml down
  exit 0
fi

command -v docker >/dev/null || { echo "Docker is required"; exit 1; }
mkdir -p secrets && chmod 700 secrets

# secrets stay in ./secrets (git-ignored)
if [ ! -s secrets/slack-webhook.txt ]; then
  read -r -s -p "Slack incoming webhook URL (leave empty to skip Slack): " hook; echo
  printf '%s' "$hook" > secrets/slack-webhook.txt
fi
chmod 600 secrets/slack-webhook.txt
[ -s secrets/grafana-admin-password ] || openssl rand -hex 12 > secrets/grafana-admin-password
[ -s secrets/jenkins-admin-password ] || openssl rand -hex 12 > secrets/jenkins-admin-password

export SLACK_WEBHOOK_FILE="$PWD/secrets/slack-webhook.txt"
export GRAFANA_ADMIN_PASSWORD="$(cat secrets/grafana-admin-password)"
export JENKINS_ADMIN_PASSWORD="$(cat secrets/jenkins-admin-password)"

echo "==> Building the scanner image"
docker build -q -t vuln-scanner:local .

echo "==> Starting the monitoring stack"
docker compose -f monitoring/docker-compose.yml up -d

echo "==> Starting Jenkins"
docker compose -f jenkins/docker-compose.yml up -d --build

cat <<EOF

Done.
  Grafana      http://localhost:3000   (admin / secrets/grafana-admin-password, anonymous read-only view enabled)
  Prometheus   http://localhost:9090
  Alertmanager http://localhost:9093
  Jenkins      http://localhost:8080   (admin / secrets/jenkins-admin-password)

Scan an image:
  docker run --rm --network vuln-net -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/cache \\
    -v "\$PWD/reports:/app/reports" -e PUSHGATEWAY_URL=http://pushgateway:9091 vuln-scanner:local scan nginx:1.27-alpine
EOF
