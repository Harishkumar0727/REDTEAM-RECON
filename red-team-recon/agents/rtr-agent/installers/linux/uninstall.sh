#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo) to uninstall rtr-agent." >&2
  exit 1
fi

systemctl disable --now rtr-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/rtr-agent.service
systemctl daemon-reload
rm -rf /opt/rtr-agent /var/lib/rtr-agent
id -u rtr-agent >/dev/null 2>&1 && userdel rtr-agent || true
echo "rtr-agent cleanly uninstalled."
