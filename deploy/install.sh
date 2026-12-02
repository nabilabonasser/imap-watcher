#!/usr/bin/env bash
set -euo pipefail

# Idempotent installer for imap-watcher on systemd-based Linux distributions.
# Usage:
#   sudo ./deploy/install.sh          # Standard mTLS + SASL EXTERNAL (zero external deps)
#   sudo ./deploy/install.sh --m365   # Also install MSAL/cryptography for M365 XOAUTH2 cert auth

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root (e.g., sudo $0)" >&2
    exit 1
fi

INSTALL_EXTRA=""
if [[ "${1:-}" == "--m365" ]]; then
    INSTALL_EXTRA="[m365]"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_DIR="/opt/imap-watcher"
CFG_DIR="/etc/imap-watcher"
CERT_DIR="${CFG_DIR}/certs"
STATE_DIR="/var/lib/imap-watcher"
SERVICE_USER="imap-watcher"

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    echo "Creating system user '${SERVICE_USER}'..."
    useradd --system --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

echo "Installing application to ${APP_DIR}..."
install -d -m 0755 "${APP_DIR}"
cp -r "${REPO_DIR}/pyproject.toml" "${REPO_DIR}/README.md" "${REPO_DIR}/src" "${APP_DIR}/"

if [[ ! -d "${APP_DIR}/.venv" ]]; then
    python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install --upgrade pip >/dev/null
"${APP_DIR}/.venv/bin/pip" install --no-cache-dir "${APP_DIR}${INSTALL_EXTRA}"

echo "Preparing configuration and state directories..."
install -d -o root -g "${SERVICE_USER}" -m 0750 "${CFG_DIR}"
install -d -o root -g "${SERVICE_USER}" -m 0750 "${CERT_DIR}"
install -d -o "${SERVICE_USER}" -g "${SERVICE_USER}" -m 0750 "${STATE_DIR}"

if [[ ! -f "${CFG_DIR}/config.toml" ]]; then
    install -o root -g "${SERVICE_USER}" -m 0640 \
        "${REPO_DIR}/config.example.toml" "${CFG_DIR}/config.toml"
    echo "Created ${CFG_DIR}/config.toml from config.example.toml"
else
    echo "Keeping existing ${CFG_DIR}/config.toml"
fi

echo "Installing systemd unit..."
install -m 0644 "${REPO_DIR}/deploy/imap-watcher.service" /etc/systemd/system/imap-watcher.service
systemctl daemon-reload

cat <<EOF

Installation complete! Next steps:
  1. Place your client certificate and private key in ${CERT_DIR}/:
       sudo install -o ${SERVICE_USER} -g ${SERVICE_USER} -m 0644 client.crt ${CERT_DIR}/client.crt
       sudo install -o ${SERVICE_USER} -g ${SERVICE_USER} -m 0600 client.key ${CERT_DIR}/client.key
     (Or use systemd LoadCredential= in /etc/systemd/system/imap-watcher.service so the key stays root-owned 0400.)
  2. Edit ${CFG_DIR}/config.toml with your IMAP/SMTP hosts, shared mailbox, and rules.
  3. Validate config and certificate:
       sudo -u ${SERVICE_USER} ${APP_DIR}/.venv/bin/imap-watcher --config ${CFG_DIR}/config.toml --check-config
  4. Test safely in dry-run mode:
       sudo -u ${SERVICE_USER} ${APP_DIR}/.venv/bin/imap-watcher --config ${CFG_DIR}/config.toml --dry-run --once
  5. Enable and start the service:
       sudo systemctl enable --now imap-watcher.service
       sudo journalctl -u imap-watcher.service -f
EOF
