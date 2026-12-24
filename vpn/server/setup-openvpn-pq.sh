#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_root

ALLOW_CLASSICAL_FALLBACK=false
for arg in "$@"; do
    case "$arg" in
        --allow-classical-fallback)
            ALLOW_CLASSICAL_FALLBACK=true
            ;;
        *)
            log_err "Unknown argument: $arg"
            exit 1
            ;;
    esac
done

OVPN_PORT="${OVPN_PORT:-1194}"
OVPN_PROTO="${OVPN_PROTO:-udp}"
OVPN_SUBNET="${OVPN_SUBNET:-10.66.67.0}"
OVPN_NETMASK="${OVPN_NETMASK:-255.255.255.0}"
OVPN_TLS_GROUPS="${OVPN_TLS_GROUPS:-X25519MLKEM768:SecP384r1MLKEM1024}"
OVPN_RENEG_SEC="${OVPN_RENEG_SEC:-1800}"
CLIENT_NAME="${CLIENT_NAME:-windows-pc}"
DNS_SERVERS="${DNS_SERVERS:-9.9.9.9, 1.1.1.1}"
CLIENT_OUT_DIR="/root/pq-vpn-clients"

log_info "Installing OpenVPN, Easy-RSA, OpenSSL, and UFW..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openvpn easy-rsa openssl ufw iptables-persistent iproute2 curl

OPENSSL_VER="$(openssl version 2>/dev/null || true)"
log_info "Detected OpenSSL: ${OPENSSL_VER}"

HAS_MLKEM=false
if openssl list -kem-algorithms 2>/dev/null | grep -qiE 'ML-KEM-768|X25519MLKEM768'; then
    HAS_MLKEM=true
fi

if [[ "$HAS_MLKEM" != true ]]; then
    if [[ "$ALLOW_CLASSICAL_FALLBACK" == true ]]; then
        log_warn "OpenSSL 3.5+ ML-KEM algorithms not found! Falling back to classical X25519 because --allow-classical-fallback was passed."
        OVPN_TLS_GROUPS="X25519:secp384r1"
    else
        log_err "Post-quantum ML-KEM (OpenSSL 3.5+) is NOT available on this OS (${OPENSSL_VER})."
        log_err "Refusing silent classical downgrade. Recommended: deploy on Ubuntu 26.04 LTS or Debian 13+ (or build OpenSSL 3.5+ / OpenVPN 2.7)."
        log_err "If you explicitly want classical-only OpenVPN for testing, re-run with --allow-classical-fallback."
        exit 2
    fi
fi

OVPN_VER="$(openvpn --version 2>/dev/null | head -n1 || true)"
log_info "Detected OpenVPN: ${OVPN_VER}"

enable_ip_forwarding
ensure_dir_secure /etc/openvpn/server 700
ensure_dir_secure "$CLIENT_OUT_DIR" 700

PUB_IFACE="$(detect_public_iface)"
PUB_IP="$(detect_public_ip)"

PKI_DIR="/etc/openvpn/easy-rsa"
if [[ ! -d "${PKI_DIR}/pki" ]]; then
    make-cadir "$PKI_DIR"
    chmod 700 "$PKI_DIR"
    cat > "${PKI_DIR}/vars" <<'EOF'
set_var EASYRSA_ALGO ec
set_var EASYRSA_CURVE secp384r1
set_var EASYRSA_DIGEST "sha384"
set_var EASYRSA_CA_EXPIRE 3650
set_var EASYRSA_CERT_EXPIRE 1095
set_var EASYRSA_BATCH "1"
EOF
    (
        cd "$PKI_DIR"
        ./easyrsa init-pki
        ./easyrsa build-ca nopass
        ./easyrsa build-server-full server nopass
        ./easyrsa build-client-full "$CLIENT_NAME" nopass
        ./easyrsa gen-crl
    )
elif [[ ! -f "${PKI_DIR}/pki/issued/${CLIENT_NAME}.crt" ]]; then
    (
        cd "$PKI_DIR"
        ./easyrsa build-client-full "$CLIENT_NAME" nopass
    )
fi

cp "${PKI_DIR}/pki/ca.crt" /etc/openvpn/server/ca.crt
cp "${PKI_DIR}/pki/issued/server.crt" /etc/openvpn/server/server.crt
cp "${PKI_DIR}/pki/private/server.key" /etc/openvpn/server/server.key
cp "${PKI_DIR}/pki/crl.pem" /etc/openvpn/server/crl.pem
chmod 600 /etc/openvpn/server/server.key
chmod 644 /etc/openvpn/server/ca.crt /etc/openvpn/server/server.crt /etc/openvpn/server/crl.pem

if [[ ! -f /etc/openvpn/server/ta.key ]]; then
    umask 077
    openvpn --genkey secret /etc/openvpn/server/ta.key
fi
chmod 600 /etc/openvpn/server/ta.key

DNS_PUSH_LINES=""
IFS=',' read -ra DNS_ARR <<< "$DNS_SERVERS"
for d in "${DNS_ARR[@]}"; do
    d_trimmed="$(printf '%s' "$d" | xargs)"
    if [[ -n "$d_trimmed" ]]; then
        DNS_PUSH_LINES="${DNS_PUSH_LINES}push \"dhcp-option DNS ${d_trimmed}\"\n"
    fi
done

cat > /etc/openvpn/server/pq-server.conf <<EOF
port ${OVPN_PORT}
proto ${OVPN_PROTO}
dev tun
topology subnet
server ${OVPN_SUBNET} ${OVPN_NETMASK}
ifconfig-pool-persist /var/log/openvpn/ipp.txt

ca /etc/openvpn/server/ca.crt
cert /etc/openvpn/server/server.crt
key /etc/openvpn/server/server.key
dh none
crl-verify /etc/openvpn/server/crl.pem
tls-crypt /etc/openvpn/server/ta.key

tls-version-min 1.3
tls-groups ${OVPN_TLS_GROUPS}
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA512
allow-compression no
reneg-sec ${OVPN_RENEG_SEC}

push "redirect-gateway def1 bypass-dhcp"
push "block-outside-dns"
$(printf '%b' "$DNS_PUSH_LINES")
keepalive 10 120
persist-key
persist-tun
user nobody
group nogroup
verb 3
status /var/log/openvpn/pq-server-status.log
EOF
mkdir -p /var/log/openvpn
chmod 600 /etc/openvpn/server/pq-server.conf

if ! iptables -t nat -C POSTROUTING -s "${OVPN_SUBNET}/${OVPN_NETMASK}" -o "$PUB_IFACE" -j MASQUERADE 2>/dev/null; then
    iptables -t nat -A POSTROUTING -s "${OVPN_SUBNET}/${OVPN_NETMASK}" -o "$PUB_IFACE" -j MASQUERADE
fi
if ! iptables -C FORWARD -s "${OVPN_SUBNET}/${OVPN_NETMASK}" -j ACCEPT 2>/dev/null; then
    iptables -A FORWARD -s "${OVPN_SUBNET}/${OVPN_NETMASK}" -j ACCEPT
fi
if ! iptables -C FORWARD -d "${OVPN_SUBNET}/${OVPN_NETMASK}" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
    iptables -A FORWARD -d "${OVPN_SUBNET}/${OVPN_NETMASK}" -m state --state RELATED,ESTABLISHED -j ACCEPT
fi
netfilter-persistent save >/dev/null 2>&1 || true

ensure_ufw_rule "$OVPN_PORT" "$OVPN_PROTO"
systemctl enable openvpn-server@pq-server >/dev/null
systemctl restart openvpn-server@pq-server

OVPN_OUT="${CLIENT_OUT_DIR}/${CLIENT_NAME}-pq.ovpn"
umask 077
{
    cat <<EOF
client
dev tun
proto ${OVPN_PROTO}
remote ${PUB_IP} ${OVPN_PORT}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.3
tls-groups ${OVPN_TLS_GROUPS}
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA512
allow-compression no
reneg-sec ${OVPN_RENEG_SEC}
block-outside-dns
verb 4

<ca>
$(cat /etc/openvpn/server/ca.crt)
</ca>

<cert>
$(openssl x509 -in "${PKI_DIR}/pki/issued/${CLIENT_NAME}.crt")
</cert>

<key>
$(cat "${PKI_DIR}/pki/private/${CLIENT_NAME}.key")
</key>

<tls-crypt>
$(cat /etc/openvpn/server/ta.key)
</tls-crypt>
EOF
} > "$OVPN_OUT"
chmod 600 "$OVPN_OUT"

log_info "OpenVPN PQ setup complete. Client profile: ${OVPN_OUT}"
