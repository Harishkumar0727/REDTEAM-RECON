#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo) to install the rtr-agent systemd service." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_SRC="$(cd "${SCRIPT_DIR}/../.." && pwd)"

id -u rtr-agent >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin rtr-agent
mkdir -p /opt/rtr-agent /var/lib/rtr-agent
chown -R rtr-agent:rtr-agent /var/lib/rtr-agent
chmod 0700 /var/lib/rtr-agent

python3 -m venv /opt/rtr-agent/venv
/opt/rtr-agent/venv/bin/pip install --upgrade pip
/opt/rtr-agent/venv/bin/pip install "${AGENT_SRC}"

cp "${SCRIPT_DIR}/rtr-agent.service" /etc/systemd/system/rtr-agent.service
systemctl daemon-reload
systemctl enable --now rtr-agent.service
echo "Installed and started rtr-agent.service as least-privilege user 'rtr-agent'."
