# Contributing to `open-pqc`

Thank you for helping make post-quantum cryptography accessible to everyone!

## Guiding Principles

1. **Zero external npm dependencies:** Core library, CLI, and local Web UI rely exclusively on Node.js `>= 24.0.0` built-in modules (`node:crypto`, `node:http`, `node:fs`, etc.).
2. **Never roll custom cryptography:** Only use NIST/IETF-standardized primitives provided by OpenSSL 3.5+ (or vetted native VPN tools under `vpn/`).
3. **No silent classical downgrades:** Any security-critical operation must fail loudly rather than quietly falling back to weaker algorithms.
4. **Cross-platform compatibility:** Changes must work on Windows, macOS, and Linux. Keep `.sh` files LF-only (enforced via `.gitattributes`) and `.ps1` scripts compatible with Windows PowerShell 5.1.

## Running Tests

### Core Library, CLI, and Web UI (Windows / macOS / Linux)
Requires Node.js 24+:
```bash
npm test
```

### Self-Hosted PQ VPN Kit (Windows PowerShell)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\vpn\tests\Verify-Kit.ps1
```

### Self-Hosted PQ VPN Bash Syntax (Linux / macOS)
```bash
bash -n vpn/server/*.sh
```

## Pull Request Checklist

- All existing tests pass and new behavior is covered by tests in `test/` or `vpn/tests/`.
- No secrets, private keys (`*.key.json`), `.pqc` envelopes, `.conf`, or `.ovpn` files are committed.
- If changing any envelope, vault, key, or signature format, update `docs/SPECIFICATION.md` and bump format versions cleanly rather than breaking v1 compatibility.
