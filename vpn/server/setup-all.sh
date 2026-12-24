#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_root

SKIP_WIREGUARD=false
SKIP_OPENVPN=false
WITH_ROSENPASS=false
ALLOW_CLASSICAL_FALLBACK=false

for arg in "$@"; do
    case "$arg" in
        --skip-wireguard)
            SKIP_WIREGUARD=true
            ;;
        --skip-openvpn)
            SKIP_OPENVPN=true
            ;;
        --with-rosenpass)
            WITH_ROSENPASS=true
            ;;
        --allow-classical-fallback)
            ALLOW_CLASSICAL_FALLBACK=true
            ;;
        *)
            log_err "Unknown option: $arg"
            exit 1
            ;;
    esac
done

chmod +x "${SCRIPT_DIR}"/*.sh

if [[ "$SKIP_WIREGUARD" != true ]]; then
    bash "${SCRIPT_DIR}/setup-wireguard.sh"
fi

if [[ "$SKIP_OPENVPN" != true ]]; then
    if [[ "$ALLOW_CLASSICAL_FALLBACK" == true ]]; then
        bash "${SCRIPT_DIR}/setup-openvpn-pq.sh" --allow-classical-fallback
    else
        bash "${SCRIPT_DIR}/setup-openvpn-pq.sh"
    fi
fi

if [[ "$WITH_ROSENPASS" == true ]]; then
    bash "${SCRIPT_DIR}/setup-rosenpass.sh"
fi

log_info "=== Deployment Summary ==="
ls -la /root/pq-vpn-clients 2>/dev/null || true
if [[ "$SKIP_WIREGUARD" != true ]]; then
    systemctl is-active wg-quick@wg0 || true
fi
if [[ "$SKIP_OPENVPN" != true ]]; then
    systemctl is-active openvpn-server@pq-server || true
fi
if [[ "$WITH_ROSENPASS" == true ]]; then
    systemctl is-active rosenpass.service || true
fi
