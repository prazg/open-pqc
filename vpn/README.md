# Personal Post-Quantum VPN Kit (Windows 11 + Linux VPS)

A self-hosted, dual-stack **Post-Quantum VPN** deployment kit built exclusively from vetted, standardized cryptographic primitives—no homegrown ciphers.

It protects all traffic leaving your Windows PC (especially over your local **WPA2 Wi-Fi**) by wrapping it inside a post-quantum encrypted tunnel to a Linux VPS you control.

---

## What Each Stack Gives You

| Stack | Key Exchange / Protection | Data Cipher | Quantum Resistance | Best For |
|---|---|---|---|---|
| **1. WireGuard + 256-bit PSK** | `Noise_IKpsk2` (Curve25519 + unique 256-bit CSPRNG `PresharedKey`) + 1-command PSK rotation | ChaCha20-Poly1305 (256-bit) | **Post-quantum confidentiality** (defeats "harvest now, decrypt later") | Everyday speed, battery life, native Windows WireGuard app |
| **1b. Optional Rosenpass** *(Linux / WSL2 peers)* | Hybrid **Classic McEliece + ML-KEM** rotating WireGuard's PSK every ~2 minutes | ChaCha20-Poly1305 (256-bit) | **Post-quantum confidentiality + automated PQ forward secrecy** | Linux / WSL2 devices |
| **2. OpenVPN 2.7 + OpenSSL 3.5+** | Native TLS 1.3 hybrid **`X25519MLKEM768`** / **`SecP384r1MLKEM1024`** + `tls-crypt` pre-handshake wrapping | AES-256-GCM / ChaCha20-Poly1305 | **Native NIST ML-KEM hybrid PQ forward secrecy** on Windows | Maximum PQ key-exchange agility on Windows today |

---

## Step 1: Launch a Linux VPS (~$4–$6/month or Free Tier)

1. Spin up a fresh **Ubuntu 26.04 LTS** (recommended for native OpenSSL 3.5+ / OpenVPN 2.7 ML-KEM support) or **Debian 13+** VPS from Hetzner, DigitalOcean, Vultr, or Oracle Cloud Free Tier.
2. Add your SSH public key (`~/.ssh/id_ed25519.pub`) during server creation.
   - Don't have an SSH key on Windows yet? Run in PowerShell:
     ```powershell
     ssh-keygen -t ed25519
     ```
3. In your cloud provider's firewall / security group, open:
   - `22/tcp` (SSH)
   - `51820/udp` (WireGuard)
   - `1194/udp` (OpenVPN)
   - `9999/udp` *(only if enabling Rosenpass for Linux/WSL2 peers)*

---

## Step 2: Configure & Deploy in 3 Commands

Open PowerShell in this folder (`open-pqc\vpn`):

### 1. Create your config
```powershell
Copy-Item .\config.example.json .\config.json
notepad .\config.json
```
Fill in `vpsHost` (your VPS public IP), `vpsUser` (usually `root` or `ubuntu`), and `sshKeyPath`.

### 2. Install the Windows VPN clients
```powershell
.\windows\Install-WindowsClients.ps1
```
This installs **WireGuard for Windows** and **OpenVPN Community Client** via `winget`, and checks whether your installed `openvpn.exe` links against **OpenSSL 3.5+** (`X25519MLKEM768`).

### 3. Deploy to your VPS and download your locked-down profiles
```powershell
.\windows\Deploy-VPS.ps1
```
This uploads `server/*.sh`, configures both WireGuard and OpenVPN 2.7 (`X25519MLKEM768`) on your VPS, downloads your client profiles into `profiles\`, and locks down Windows NTFS permissions (`icacls`) to your user account only.

> **No silent downgrade:** If your VPS OS has OpenSSL older than 3.5, `setup-openvpn-pq.sh` will refuse to silently downgrade to classical X25519 and will exit with clear upgrade instructions (unless you explicitly pass `-AllowClassicalFallback` for testing).

---

## Step 3: Import Profiles & Connect

1. **WireGuard (fastest daily driver):**
   - Open the **WireGuard** Windows app → **Import tunnel(s) from file** → select `profiles\<clientName>-wg.conf` → click **Activate**.
2. **OpenVPN PQ (native ML-KEM TLS 1.3):**
   - Open **OpenVPN GUI** → right-click the tray icon → **Import** → **Import file...** → select `profiles\<clientName>-pq.ovpn` → **Connect**.
3. **Add extra devices (phone, tablet, laptop):**
   On your VPS via SSH:
   ```bash
   sudo /usr/local/sbin/pq-wg-add-client my-phone
   ```
   It generates a dedicated keypair, a unique 256-bit PSK, and prints a scannable QR code.

---

## Rotating Your WireGuard Pre-Shared Key (PSK)

Rotate your WireGuard PSK on demand (safely piped over SSH `stdin`, never passed in command-line arguments):

```powershell
.\windows\Rotate-WireGuardPSK.ps1 -RestartTunnel
```

To rotate automatically every week via **Windows Task Scheduler**, create a scheduled task running:
```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "open-pqc\vpn\windows\Rotate-WireGuardPSK.ps1" -RestartTunnel
```
*(Run with highest privileges if `-RestartTunnel` restarts the Windows `WireGuardTunnel$...` service.)*

---

## Verify Post-Quantum Protection

Run the audit & verification script anytime:

```powershell
# Audit local profiles only (offline)
.\windows\Test-PQConnection.ps1 -OfflineAudit

# Audit profiles + check live tunnel services and OpenVPN ML-KEM logs
.\windows\Test-PQConnection.ps1
```

On the VPS, you can also check active tunnels:
```bash
sudo wg show
sudo journalctl -u openvpn-server@pq-server -n 50 --no-pager
```

---

## Honest Security Notes (What This Protects—and What It Doesn't)

1. **Your local Wi-Fi (`WPA2-Personal`) and ISP are shielded:** Anyone capturing packets on your Wi-Fi or ISP line sees only WireGuard (`ChaCha20-Poly1305` + 256-bit `PresharedKey`) or OpenVPN (`TLS 1.3` + `X25519MLKEM768` + `AES-256-GCM` + `tls-crypt`).
2. **VPS trust boundary:** Self-hosting means *you* control the endpoint instead of a third-party VPN company, **but** your VPS provider's network sits at the exit side. Standard HTTPS/TLS traffic (`X25519MLKEM768` in Chrome/Edge/Firefox) remains end-to-end encrypted all the way to the destination website.
3. **WireGuard PSK vs. OpenVPN ML-KEM:**
   - WireGuard's `PresharedKey` gives **post-quantum confidentiality** (recorded traffic cannot be decrypted later even by a quantum computer that breaks Curve25519), assuming the PSK itself isn't stolen from your PC or VPS later. Rotating the PSK with `Rotate-WireGuardPSK.ps1` limits exposure windows.
   - OpenVPN 2.7 + OpenSSL 3.5+ negotiates ephemeral **`X25519MLKEM768`** keys on every handshake and renegotiates (`reneg-sec 1800`), giving **ephemeral post-quantum forward secrecy** natively on Windows.
4. **Keep `config.json` and `profiles/` private:** Both are listed in `.gitignore`. Never commit or share `.conf`, `.ovpn`, or `.key` files.
