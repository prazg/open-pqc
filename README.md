# open-pqc

**Open-access, zero-dependency universal post-quantum encryption for everyone.**

Protect files, messages, software artifacts, and entire Wi-Fi/internet connections using **NIST-standardized post-quantum cryptography**—with zero external npm dependencies and zero custom ciphers.

| Layer | Standard | Default Algorithm |
|---|---|---|
| Post-quantum key encapsulation | NIST FIPS 203 | `ML-KEM-1024` (Category 5) / `ML-KEM-768` (Category 3) |
| Hybrid classical key agreement | RFC 7748 | `X25519` |
| Hybrid combiner / KDF | NIST SP 800-227 / RFC 5869 | `HKDF-SHA384` |
| Authenticated encryption | NIST SP 800-38D | `AES-256-GCM` with canonical JSON header as AAD |
| Post-quantum digital signatures | NIST FIPS 204 | `ML-DSA-87` (Category 5) / `ML-DSA-65` (Category 3) |
| Private vault encryption | RFC 7914 | `scrypt` (`N=32768, r=8, p=1`) + `AES-256-GCM` |
| Network / Wi-Fi VPN (`vpn/`) | OpenVPN 2.7 / OpenSSL 3.5+ & WireGuard | `X25519MLKEM768` + `AES-256-GCM` + `tls-crypt` / WireGuard + 256-bit PSK |

---

## Requirements

- **Node.js `>= 24.0.0`** (ships with OpenSSL 3.5+ native `ML-KEM` and `ML-DSA` support).
- Works identically on **Windows, macOS, and Linux**.
- **Zero npm packages to install**—everything runs on Node.js built-ins.

Verify your runtime:
```bash
node bin/open-pqc.mjs info
```

---

## Quick Start: Local Web UI (Easiest)

Launch the offline browser workbench bound strictly to `127.0.0.1` (zero CDN requests, strict CSP, per-session CSRF token):

```bash
npm run ui
```
Then open `http://127.0.0.1:4317` to generate keys, encrypt/decrypt files or text, sign/verify, and inspect `.pqc` envelopes visually.

---

## Quick Start: CLI

```bash
# 1. Generate a post-quantum identity (Category 5: ML-KEM-1024 + X25519 + ML-DSA-87)
node bin/open-pqc.mjs keygen --out ./alice --label alice --passphrase "strong-passphrase"

# 2. Encrypt a message or file for Alice (hybrid X25519 + ML-KEM-1024 + AES-256-GCM)
node bin/open-pqc.mjs encrypt --to ./alice.pub.json --text "hello quantum world" --out ./secret.pqc
node bin/open-pqc.mjs encrypt --to ./alice.pub.json --in ./document.pdf --out ./document.pdf.pqc

# 3. Decrypt using Alice's encrypted private vault
node bin/open-pqc.mjs decrypt --key ./alice.key.json --in ./secret.pqc --passphrase "strong-passphrase"

# 4. Sign & verify files with ML-DSA-87
node bin/open-pqc.mjs sign --key ./alice.key.json --in ./document.pdf --out ./document.pdf.sig.json --passphrase "strong-passphrase"
node bin/open-pqc.mjs verify --pub ./alice.pub.json --sig ./document.pdf.sig.json --in ./document.pdf

# 5. Inspect any open-pqc artifact without decrypting
node bin/open-pqc.mjs inspect --in ./secret.pqc
```

> Tip: For scripts/CI, prefer `--passphrase-env MY_PASSPHRASE` instead of `--passphrase` on the command line so passphrases never appear in shell history.

---

## Quick Start: JavaScript / ESM Library

```js
import {
  generateIdentity,
  encryptData,
  decryptData,
  signData,
  verifyData,
  inspectObject,
} from './src/index.mjs';

const alice = generateIdentity({ label: 'alice', level: 1024, passphrase: 'strong-passphrase' });
const bob = generateIdentity({ label: 'bob', level: 1024, passphrase: 'another-strong-passphrase' });

// Bob encrypts + signs for Alice
const envelope = encryptData('Confidential note', alice.publicBundle, {
  filename: 'note.txt',
  signerVault: bob.privateVault,
  signerPassphrase: 'another-strong-passphrase',
});

// Alice verifies Bob's ML-DSA-87 signature BEFORE decrypting
const result = decryptData(envelope, alice.privateVault, {
  passphrase: 'strong-passphrase',
  verifySenderPublicBundle: bob.publicBundle,
});

console.log(result.plaintext.toString('utf8')); // "Confidential note"
console.log(result.verifiedSigner); // Bob's 16-hex keyId
```

---

## Self-Hosted Post-Quantum VPN (`vpn/`)

Want to protect **all Wi-Fi and internet traffic** leaving your PC? See [`vpn/README.md`](vpn/README.md) for the turnkey dual-stack VPN kit:

- **WireGuard + 256-bit CSPRNG PSK** with 1-command rotation (`vpn/windows/Rotate-WireGuardPSK.ps1`) + optional **Rosenpass** (`vpn/server/setup-rosenpass.sh`) for Linux/WSL2 peers.
- **OpenVPN 2.7 + OpenSSL 3.5+** enforcing native TLS 1.3 hybrid **`X25519MLKEM768` / `SecP384r1MLKEM1024`**, `AES-256-GCM`, `tls-crypt`, and `block-outside-dns` (no silent classical downgrade).

---

## Repository Structure

```text
open-pqc/
├── bin/open-pqc.mjs         # Cross-platform CLI
├── src/                     # Zero-dependency ESM PQC library
│   ├── constants.mjs        # Format tags, NIST Category 3 & 5 presets, scrypt params
│   ├── runtime.mjs          # OpenSSL 3.5+ / FIPS 203 & 204 runtime guard
│   ├── keys.mjs             # Identity generation, scrypt+AES-256-GCM vault, fingerprints
│   ├── crypto.mjs           # Hybrid X25519+ML-KEM envelope, ML-DSA signatures, inspect
│   └── index.mjs            # Public exports
├── web/                     # Local offline Web UI (127.0.0.1, CSP + CSRF protected)
├── vpn/                     # Self-hosted dual-stack PQ VPN kit (WireGuard + OpenVPN 2.7)
├── docs/SPECIFICATION.md    # Exact format & cryptographic protocol specification
├── test/                    # Automated unit, CLI, and Web UI tests (node:test)
├── .github/workflows/ci.yml # Cross-platform GitHub Actions CI
├── SECURITY.md              # Threat model, caveats, and vulnerability reporting
├── CONTRIBUTING.md          # Contribution guide
└── LICENSE                  # MIT License
```

---

## Running Tests

```bash
# Core library, CLI, and local Web UI tests (Windows / macOS / Linux)
npm test

# VPN kit offline verification (Windows PowerShell)
powershell -NoProfile -ExecutionPolicy Bypass -File vpn/tests/Verify-Kit.ps1
```

---

## Publishing This Repo to GitHub

1. Create a new empty public repository named `open-pqc` at https://github.com/new (do **not** initialize with a README or license).
2. Run:
   ```bash
   git remote add origin https://github.com/<your-username>/open-pqc.git
   git push -u origin main
   ```

---

## License & Security Notice

Released under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for threat model details, responsible disclosure instructions, and honest audit caveats.
