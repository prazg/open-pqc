#!/usr/bin/env bash
set -euo pipefail

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_err() {
    printf '[ERROR] %s\n' "$*" >&2
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        log_err "This script must be run as root (or via sudo)."
        exit 1
    fi
}

ensure_dir_secure() {
    local dir_path="$1"
    local mode="${2:-700}"
    mkdir -p "$dir_path"
    chmod "$mode" "$dir_path"
}

detect_public_iface() {
    local iface=""
    iface="$(ip -o -4 route show to default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -z "$iface" ]]; then
        iface="$(ip -o link show up 2>/dev/null | awk -F': ' '$2 != "lo" {print $2; exit}' | cut -d'@' -f1)"
    fi
    if [[ -z "$iface" ]]; then
        log_err "Could not detect default public network interface."
        exit 1
    fi
    printf '%s' "$iface"
}

detect_public_ip() {
    local ip_addr=""
    if [[ -n "${VPS_PUBLIC_IP:-}" ]]; then
        printf '%s' "$VPS_PUBLIC_IP"
        return 0
    fi
    local iface
    iface="$(detect_public_iface)"
    ip_addr="$(ip -4 -o addr show dev "$iface" scope global 2>/dev/null | awk '{print $4}' | cut -d'/' -f1 | head -n1)"
    if [[ -z "$ip_addr" ]] || [[ "$ip_addr" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.) ]]; then
        if command -v curl >/dev/null 2>&1; then
            local ext_ip
            ext_ip="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
            if [[ "$ext_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                ip_addr="$ext_ip"
            fi
        fi
    fi
    if [[ -z "$ip_addr" ]]; then
        log_err "Could not detect public IPv4 address. Set VPS_PUBLIC_IP and retry."
        exit 1
    fi
    printf '%s' "$ip_addr"
}

enable_ip_forwarding() {
    local sysctl_file="/etc/sysctl.d/99-pq-vpn-forward.conf"
    cat > "$sysctl_file" <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
    chmod 644 "$sysctl_file"
    sysctl --system >/dev/null
    log_info "Enabled IPv4/IPv6 forwarding via $sysctl_file"
}

ensure_ufw_rule() {
    local port="$1"
    local proto="${2:-udp}"
    if ! command -v ufw >/dev/null 2>&1; then
        log_warn "ufw not installed; skipping firewall rule for ${port}/${proto}."
        return 0
    fi
    if ! ufw status | grep -qE "Status:\s+active"; then
        ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1 || true
        ufw --force enable >/dev/null
    fi
    ufw allow "${port}/${proto}" >/dev/null
    log_info "Allowed ${port}/${proto} in UFW"
}
