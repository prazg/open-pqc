#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_root

ROSENPASS_PORT="${ROSENPASS_PORT:-9999}"
CLIENT_NAME="${CLIENT_NAME:-windows-pc}"
WG_DIR="/etc/wireguard"
WG_CONF="${WG_DIR}/wg0.conf"
RP_DIR="/etc/rosenpass"
CLIENT_OUT_DIR="/root/pq-vpn-clients"

if [[ ! -f "$WG_CONF" ]] || [[ ! -f "${WG_DIR}/clients/${CLIENT_NAME}.pub" ]]; then
    log_err "WireGuard server and peer ${CLIENT_NAME} must be set up before enabling Rosenpass."
    exit 1
fi

if ! command -v rosenpass >/dev/null 2>&1; then
    log_info "Attempting to install rosenpass via apt..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    if ! apt-get install -y -qq rosenpass 2>/dev/null; then
        log_err "rosenpass package is not available in your apt repositories."
        log_err "Install rosenpass from https://rosenpass.eu (or Cargo) and re-run setup-rosenpass.sh."
        exit 2
    fi
fi

ensure_dir_secure "$RP_DIR" 700
ensure_dir_secure "${RP_DIR}/server-sk" 700
ensure_dir_secure "${RP_DIR}/server-pk" 755
ensure_dir_secure "${RP_DIR}/peer-sk" 700
ensure_dir_secure "${RP_DIR}/peer-pk" 755
ensure_dir_secure "$CLIENT_OUT_DIR" 700

if [[ ! -f "${RP_DIR}/server-pk/pqpk" ]]; then
    rosenpass gen-keys --secret-key "${RP_DIR}/server-sk" --public-key "${RP_DIR}/server-pk"
fi
if [[ ! -f "${RP_DIR}/peer-pk/pqpk" ]]; then
    rosenpass gen-keys --secret-key "${RP_DIR}/peer-sk" --public-key "${RP_DIR}/peer-pk"
fi

WG_CLIENT_PUB="$(cat "${WG_DIR}/clients/${CLIENT_NAME}.pub")"
PUB_IP="$(detect_public_ip)"

cat > "${RP_DIR}/config.toml" <<EOF
listen = ["0.0.0.0:${ROSENPASS_PORT}"]
verbosity = "Quiet"

[keypair]
secret_key = "${RP_DIR}/server-sk"
public_key = "${RP_DIR}/server-pk"

[[peers]]
public_key = "${RP_DIR}/peer-pk"
[peers.wireguard]
interface = "wg0"
peer = "${WG_CLIENT_PUB}"
EOF
chmod 600 "${RP_DIR}/config.toml"

cat > /etc/systemd/system/rosenpass.service <<EOF
[Unit]
Description=Rosenpass Post-Quantum WireGuard PSK Rotator
After=wg-quick@wg0.service
Requires=wg-quick@wg0.service

[Service]
Type=simple
ExecStart=/usr/bin/env rosenpass exchange-config ${RP_DIR}/config.toml
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

ensure_ufw_rule "$ROSENPASS_PORT" udp
systemctl daemon-reload
systemctl enable rosenpass.service >/dev/null
systemctl restart rosenpass.service

BUNDLE_OUT="${CLIENT_OUT_DIR}/${CLIENT_NAME}-rosenpass-linux-wsl2.tar.gz"
tar -czf "$BUNDLE_OUT" -C "$RP_DIR" server-pk peer-sk peer-pk
chmod 600 "$BUNDLE_OUT"

log_info "Rosenpass enabled on UDP port ${ROSENPASS_PORT} (server: ${PUB_IP}:${ROSENPASS_PORT})."
log_info "Linux/WSL2 peer key bundle written to ${BUNDLE_OUT}."
log_info "Note: Native Windows WireGuard GUI does not integrate Rosenpass out of the box; use this bundle on Linux or WSL2 peers."
