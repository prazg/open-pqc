# Security Policy

## Cryptographic Design & Standards

`open-pqc` uses **zero custom cryptographic algorithms**. All primitives come directly from the host platform's **OpenSSL 3.5+** library exposed via Node.js `>= 24.0.0` `node:crypto`, plus vetted VPN software in `vpn/`:

| Role | Standard | Primitive |
|---|---|---|
| Post-quantum key encapsulation (default) | NIST FIPS 203 | `ML-KEM-1024` (Category 5) / `ML-KEM-768` (Category 3) |
| Classical key agreement (hybrid) | RFC 7748 | `X25519` |
| Hybrid key combiner | NIST SP 800-227 / RFC 5869 | `HKDF-SHA384` over `ssPQ \|\| ssClassical \|\| kemCt \|\| ephPub \|\| recipKemPub \|\| recipX25519Pub` |
| Authenticated symmetric encryption | NIST SP 800-38D | `AES-256-GCM` with canonical JSON header as AAD |
| Post-quantum digital signatures | NIST FIPS 204 | `ML-DSA-87` (Category 5) / `ML-DSA-65` (Category 3) |
| Private vault key derivation | RFC 7914 | `scrypt` (`N=32768, r=8, p=1`) + `AES-256-GCM` |
| Network tunneling (`vpn/`) | OpenVPN 2.7 / OpenSSL 3.5+ | TLS 1.3 `X25519MLKEM768` / `SecP384r1MLKEM1024`, `AES-256-GCM`, `tls-crypt` |
| Network tunneling (`vpn/`) | WireGuard / Rosenpass | `Noise_IKpsk2` + 256-bit CSPRNG `PresharedKey` (optional Classic McEliece + ML-KEM rotation) |

## Threat Model & Honest Caveats

- **Protected against:**
  - *Harvest-now, decrypt-later* attacks targeting asymmetric key agreement (protected by hybrid `X25519 + ML-KEM`).
  - Ciphertext, header, AAD, and signature tampering (protected by `AES-256-GCM` + canonical AAD + `ML-DSA`).
  - Offline brute-force against stolen private key vaults when protected with a strong passphrase (`scrypt` + `AES-256-GCM`).
  - Local cross-origin CSRF against the local Web UI (`127.0.0.1` binding, strict `Host` check, per-session CSRF token, strict offline CSP).
- **Important limitations:**
  - While the underlying OpenSSL 3.5+ cryptographic primitives are widely reviewed, the `open-pqc` **application/envelope wrapper layer has not yet undergone an independent third-party security audit**.
  - `open-pqc` cannot defend against a compromised OS, malware, keyloggers, or memory dumps while plaintext or unlocked keys are in RAM.
  - JavaScript garbage collection means zeroing `Buffer` contents (`buf.fill(0)`) is best-effort and cannot guarantee elimination of every transient copy in V8 memory.
  - Always verify recipient public key fingerprints out-of-band before encrypting sensitive data.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) with:
- A clear description of the issue and affected component (`src/`, `bin/`, `web/`, or `vpn/`).
- Minimal reproduction steps or proof of concept.
- Your Node.js and OpenSSL versions (`node bin/open-pqc.mjs info`).

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
