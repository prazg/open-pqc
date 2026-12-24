#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_root

WG_PORT="${WG_PORT:-51820}"
WG_SUBNET="${WG_SUBNET:-10.66.66.0/24}"
WG_SERVER_IP="${WG_SERVER_IP:-10.66.66.1}"
WG_CLIENT_IP="${WG_CLIENT_IP:-10.66.66.2}"
CLIENT_NAME="${CLIENT_NAME:-windows-pc}"
DNS_SERVERS="${DNS_SERVERS:-9.9.9.9, 1.1.1.1}"
CLIENT_OUT_DIR="/root/pq-vpn-clients"
WG_DIR="/etc/wireguard"
WG_CONF="${WG_DIR}/wg0.conf"

log_info "Installing WireGuard packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools qrencode ufw iproute2 curl

ensure_dir_secure "$WG_DIR" 700
ensure_dir_secure "${WG_DIR}/clients" 700
ensure_dir_secure "$CLIENT_OUT_DIR" 700
enable_ip_forwarding

PUB_IFACE="$(detect_public_iface)"
PUB_IP="$(detect_public_ip)"
SUBNET_PREFIX="${WG_SUBNET#*/}"

if [[ ! -f "${WG_DIR}/server.key" ]]; then
    umask 077
    wg genkey | tee "${WG_DIR}/server.key" | wg pubkey > "${WG_DIR}/server.pub"
fi
chmod 600 "${WG_DIR}/server.key"
chmod 644 "${WG_DIR}/server.pub"
SERVER_PRIV="$(cat "${WG_DIR}/server.key")"
SERVER_PUB="$(cat "${WG_DIR}/server.pub")"

CLIENT_KEY="${WG_DIR}/clients/${CLIENT_NAME}.key"
CLIENT_PUB_FILE="${WG_DIR}/clients/${CLIENT_NAME}.pub"
CLIENT_PSK_FILE="${WG_DIR}/clients/${CLIENT_NAME}.psk"

if [[ ! -f "$CLIENT_KEY" ]]; then
    umask 077
    wg genkey | tee "$CLIENT_KEY" | wg pubkey > "$CLIENT_PUB_FILE"
fi
if [[ ! -f "$CLIENT_PSK_FILE" ]]; then
    umask 077
    wg genpsk > "$CLIENT_PSK_FILE"
fi
chmod 600 "$CLIENT_KEY" "$CLIENT_PSK_FILE"
chmod 644 "$CLIENT_PUB_FILE"

CLIENT_PRIV="$(cat "$CLIENT_KEY")"
CLIENT_PUB="$(cat "$CLIENT_PUB_FILE")"
CLIENT_PSK="$(cat "$CLIENT_PSK_FILE")"

if [[ ! -f "$WG_CONF" ]]; then
    umask 077
    cat > "$WG_CONF" <<EOF
[Interface]
Address = ${WG_SERVER_IP}/${SUBNET_PREFIX}
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIV}
SaveConfig = false
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${PUB_IFACE} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${PUB_IFACE} -j MASQUERADE

# Peer: ${CLIENT_NAME}
[Peer]
PublicKey = ${CLIENT_PUB}
PresharedKey = ${CLIENT_PSK}
AllowedIPs = ${WG_CLIENT_IP}/32
EOF
    chmod 600 "$WG_CONF"
else
    log_info "Existing ${WG_CONF} found; preserving existing server config and peers."
    if ! grep -qF "$CLIENT_PUB" "$WG_CONF"; then
        cat >> "$WG_CONF" <<EOF

# Peer: ${CLIENT_NAME}
[Peer]
PublicKey = ${CLIENT_PUB}
PresharedKey = ${CLIENT_PSK}
AllowedIPs = ${WG_CLIENT_IP}/32
EOF
    fi
fi

CLIENT_CONF_OUT="${CLIENT_OUT_DIR}/${CLIENT_NAME}-wg.conf"
umask 077
cat > "$CLIENT_CONF_OUT" <<EOF
[Interface]
PrivateKey = ${CLIENT_PRIV}
Address = ${WG_CLIENT_IP}/32
DNS = ${DNS_SERVERS}

[Peer]
PublicKey = ${SERVER_PUB}
PresharedKey = ${CLIENT_PSK}
Endpoint = ${PUB_IP}:${WG_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
chmod 600 "$CLIENT_CONF_OUT"

cat > /usr/local/sbin/pq-wg-add-client <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    printf 'Run as root.\n' >&2
    exit 1
fi
if [[ $# -lt 1 ]]; then
    printf 'Usage: %s <client-name>\n' "$0" >&2
    exit 1
fi

NEW_NAME="$1"
if [[ ! "$NEW_NAME" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    printf 'Invalid client name.\n' >&2
    exit 1
fi

WG_DIR="/etc/wireguard"
WG_CONF="${WG_DIR}/wg0.conf"
CLIENT_OUT_DIR="/root/pq-vpn-clients"
mkdir -p "${WG_DIR}/clients" "$CLIENT_OUT_DIR"
chmod 700 "${WG_DIR}/clients" "$CLIENT_OUT_DIR"

if [[ -f "${WG_DIR}/clients/${NEW_NAME}.key" ]]; then
    printf 'Client %s already exists.\n' "$NEW_NAME" >&2
    exit 1
fi

SERVER_PUB="$(cat "${WG_DIR}/server.pub")"
WG_PORT="$(awk -F'=' '/^ListenPort/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "$WG_CONF")"
SERVER_ADDR="$(awk -F'=' '/^Address/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "$WG_CONF")"
SUBNET_BASE="${SERVER_ADDR%.*}"

LAST_OCTET="$(grep -oE 'AllowedIPs = [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$WG_CONF" | awk -F'.' '{print $4}' | sort -n | tail -n1)"
if [[ -z "$LAST_OCTET" ]]; then
    NEXT_OCTET=2
else
    NEXT_OCTET=$((LAST_OCTET + 1))
fi
if [[ "$NEXT_OCTET" -gt 254 ]]; then
    printf 'Subnet exhausted.\n' >&2
    exit 1
fi
NEW_IP="${SUBNET_BASE}.${NEXT_OCTET}"

umask 077
wg genkey | tee "${WG_DIR}/clients/${NEW_NAME}.key" | wg pubkey > "${WG_DIR}/clients/${NEW_NAME}.pub"
wg genpsk > "${WG_DIR}/clients/${NEW_NAME}.psk"

NEW_PRIV="$(cat "${WG_DIR}/clients/${NEW_NAME}.key")"
NEW_PUB="$(cat "${WG_DIR}/clients/${NEW_NAME}.pub")"
NEW_PSK="$(cat "${WG_DIR}/clients/${NEW_NAME}.psk")"

PUB_IFACE="$(ip -o -4 route show to default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
PUB_IP="$(ip -4 -o addr show dev "$PUB_IFACE" scope global | awk '{print $4}' | cut -d'/' -f1 | head -n1)"

cat >> "$WG_CONF" <<PEEREOF

# Peer: ${NEW_NAME}
[Peer]
PublicKey = ${NEW_PUB}
PresharedKey = ${NEW_PSK}
AllowedIPs = ${NEW_IP}/32
PEEREOF

PSK_TMP="$(mktemp)"
chmod 600 "$PSK_TMP"
trap 'rm -f "$PSK_TMP"' EXIT
printf '%s\n' "$NEW_PSK" > "$PSK_TMP"
wg set wg0 peer "$NEW_PUB" preshared-key "$PSK_TMP" allowed-ips "${NEW_IP}/32"

OUT_CONF="${CLIENT_OUT_DIR}/${NEW_NAME}-wg.conf"
cat > "$OUT_CONF" <<CLIEOF
[Interface]
PrivateKey = ${NEW_PRIV}
Address = ${NEW_IP}/32
DNS = 9.9.9.9, 1.1.1.1

[Peer]
PublicKey = ${SERVER_PUB}
PresharedKey = ${NEW_PSK}
Endpoint = ${PUB_IP}:${WG_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
CLIEOF
chmod 600 "$OUT_CONF"

printf 'Created client profile: %s (%s)\n' "$OUT_CONF" "$NEW_IP"
if command -v qrencode >/dev/null 2>&1; then
    qrencode -t ansiutf8 < "$OUT_CONF"
fi
EOF
chmod 700 /usr/local/sbin/pq-wg-add-client

cat > /usr/local/sbin/pq-wg-rotate-psk <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    printf 'Run as root.\n' >&2
    exit 1
fi
if [[ $# -ne 1 ]]; then
    printf 'Usage: %s <peer-public-key>  (reads 44-char base64 PSK from stdin)\n' "$0" >&2
    exit 1
fi

PEER_PUB="$1"
WG_CONF="/etc/wireguard/wg0.conf"

if [[ ! "$PEER_PUB" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
    printf 'Invalid WireGuard peer public key format.\n' >&2
    exit 1
fi

IFS= read -r NEW_PSK || true
NEW_PSK="${NEW_PSK//$'\r'/}"
if [[ ! "$NEW_PSK" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
    printf 'Invalid PSK format on stdin (expected 44-char base64 WireGuard key).\n' >&2
    exit 1
fi

if [[ ! -f "$WG_CONF" ]]; then
    printf 'Missing %s\n' "$WG_CONF" >&2
    exit 1
fi
if ! grep -qF "$PEER_PUB" "$WG_CONF"; then
    printf 'Peer public key not found in %s\n' "$WG_CONF" >&2
    exit 1
fi

TMP_PSK="$(mktemp)"
TMP_CONF="$(mktemp)"
chmod 600 "$TMP_PSK" "$TMP_CONF"
trap 'rm -f "$TMP_PSK" "$TMP_CONF"' EXIT

printf '%s\n' "$NEW_PSK" > "$TMP_PSK"

wg set wg0 peer "$PEER_PUB" preshared-key "$TMP_PSK"

awk -v target_pub="$PEER_PUB" -v new_psk="$NEW_PSK" '
BEGIN { in_peer = 0; matched_peer = 0; updated = 0 }
/^\[Peer\]/ {
    if (matched_peer && !updated) {
        print "PresharedKey = " new_psk
        updated = 1
    }
    in_peer = 1
    matched_peer = 0
    print
    next
}
/^\[Interface\]/ {
    if (matched_peer && !updated) {
        print "PresharedKey = " new_psk
        updated = 1
    }
    in_peer = 0
    matched_peer = 0
    print
    next
}
{
    if (in_peer && $0 ~ /^PublicKey[[:space:]]*=/) {
        val = $0
        sub(/^PublicKey[[:space:]]*=[[:space:]]*/, "", val)
        gsub(/[[:space:]]+$/, "", val)
        if (val == target_pub) {
            matched_peer = 1
        }
    }
    if (matched_peer && $0 ~ /^PresharedKey[[:space:]]*=/) {
        print "PresharedKey = " new_psk
        updated = 1
        next
    }
    print
}
END {
    if (matched_peer && !updated) {
        print "PresharedKey = " new_psk
    }
}
' "$WG_CONF" > "$TMP_CONF"

mv "$TMP_CONF" "$WG_CONF"
chmod 600 "$WG_CONF"
printf 'Rotated PSK for peer %s on live wg0 and in %s\n' "$PEER_PUB" "$WG_CONF"
EOF
chmod 700 /usr/local/sbin/pq-wg-rotate-psk

ensure_ufw_rule "$WG_PORT" udp
systemctl enable wg-quick@wg0 >/dev/null
systemctl restart wg-quick@wg0

log_info "WireGuard setup complete. Client profile: ${CLIENT_CONF_OUT}"
