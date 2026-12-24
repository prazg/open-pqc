# `open-pqc` Format & Cryptographic Specification (v1)

This document defines the exact wire/file formats and cryptographic constructions used by `open-pqc` v1 so independent implementations in Rust, Go, Python, or C can interoperate safely.

All multi-field JSON objects used as AAD or hashed for fingerprints MUST be serialized using **canonical JSON**: UTF-8 encoded with no insignificant whitespace and object keys sorted lexicographically (ascending UTF-16 code unit order for JS strings, matching standard ASCII keys).

---

## 1. Security Level Presets

| Level | NIST Category | KEM | Classical ECDH | Signature | Suite String |
|---|---|---|---|---|---|
| `1024` *(default)* | Category 5 | `ml-kem-1024` | `x25519` | `ml-dsa-87` | `X25519+ML-KEM-1024/HKDF-SHA384/AES-256-GCM` |
| `768` | Category 3 | `ml-kem-768` | `x25519` | `ml-dsa-65` | `X25519+ML-KEM-768/HKDF-SHA384/AES-256-GCM` |

---

## 2. Public Identity Bundle (`open-pqc-public-v1`)

```json
{
  "format": "open-pqc-public-v1",
  "label": "alice",
  "level": 1024,
  "suite": "X25519+ML-KEM-1024/HKDF-SHA384/AES-256-GCM",
  "kemAlgorithm": "ml-kem-1024",
  "signAlgorithm": "ml-dsa-87",
  "createdAt": "2026-12-24T00:00:00.000Z",
  "keyId": "<first 16 hex chars of fingerprint>",
  "fingerprint": "<SHA-256 hex digest>",
  "publicKeys": {
    "kem": "<SPKI PEM>",
    "x25519": "<SPKI PEM>",
    "sign": "<SPKI PEM>"
  }
}
```

**Fingerprint computation:**
```text
fingerprint = lowercase_hex(SHA-256(canonicalJson({ kem, sign, x25519 })))
keyId       = fingerprint[0..16]
```

Implementations MUST recompute and verify both `fingerprint` and `keyId` before using a public bundle.

---

## 3. Private Key Vault (`open-pqc-vault-v1`)

Encrypted form (`encrypted: true`, recommended):
```json
{
  "format": "open-pqc-vault-v1",
  "label": "alice",
  "level": 1024,
  "suite": "X25519+ML-KEM-1024/HKDF-SHA384/AES-256-GCM",
  "kemAlgorithm": "ml-kem-1024",
  "signAlgorithm": "ml-dsa-87",
  "createdAt": "2026-12-24T00:00:00.000Z",
  "keyId": "<16 hex chars>",
  "fingerprint": "<64 hex chars>",
  "encrypted": true,
  "vault": {
    "kdf": "scrypt",
    "params": { "N": 32768, "r": 8, "p": 1 },
    "salt": "<32 random bytes, base64>",
    "iv": "<12 random bytes, base64>",
    "authTag": "<16 bytes, base64>",
    "ciphertext": "<AES-256-GCM encrypted JSON { kem, x25519, sign } PKCS8 PEMs, base64>"
  }
}
```

- **KDF:** `scrypt(UTF8(passphrase), salt, dkLen=32, N=32768, r=8, p=1)`
- **AAD:** `UTF8("open-pqc-vault-v1:" + keyId)`
- **Cipher:** `AES-256-GCM`

---

## 4. Hybrid Encrypted Envelope (`open-pqc-envelope-v1`)

```json
{
  "header": {
    "format": "open-pqc-envelope-v1",
    "suite": "X25519+ML-KEM-1024/HKDF-SHA384/AES-256-GCM",
    "level": 1024,
    "recipientKeyId": "<16 hex chars>",
    "createdAt": "<ISO-8601 UTC>",
    "ephX25519Pub": "<SPKI DER, base64>",
    "kemCiphertext": "<ML-KEM ciphertext bytes, base64>",
    "kdfSalt": "<32 random bytes, base64>",
    "iv": "<12 random bytes, base64>",
    "filename": "<optional string or null>",
    "contentType": "<optional string or null>",
    "signedBy": "<signer keyId or null>"
  },
  "ciphertext": "<AES-256-GCM ciphertext, base64>",
  "authTag": "<16 bytes, base64>",
  "signature": null
}
```

When signed, `signature` is:
```json
{
  "algorithm": "ml-dsa-87",
  "signerKeyId": "<16 hex chars>",
  "signerFingerprint": "<64 hex chars>",
  "value": "<ML-DSA signature bytes, base64>"
}
```

### Hybrid Key Combiner (HKDF-SHA384)

To resist both classical and quantum adversaries as well as ciphertext/key substitution attacks, the 32-byte data encryption key (`DEK`) is derived by binding both shared secrets **and** the full public key/ciphertext transcript:

```text
ssClassical = X25519(ephPriv, recipX25519Pub)
(kemCt, ssPQ) = ML-KEM.Encaps(recipKemPub)

IKM  = ssPQ || ssClassical || kemCt || ephX25519PubDer || recipKemPubDer || recipX25519PubDer
info = UTF8("open-pqc-envelope-v1|" + suite)
DEK  = HKDF-SHA384(ikm = IKM, salt = kdfSalt, info = info, length = 32)
```

### Authenticated Encryption & AAD

```text
AAD = UTF8(canonicalJson(header))
(ciphertext, authTag) = AES-256-GCM-Encrypt(key = DEK, iv = iv, aad = AAD, plaintext = plaintext)
```

### Envelope Signature Input (Optional `ML-DSA`)

```text
digest       = SHA-384(AAD || ciphertext || authTag)
signingInput = UTF8("open-pqc-sig-v1|envelope|") || digest
signature    = ML-DSA.Sign(signerPrivKey, signingInput)
```

On decryption, if `verifySenderPublicBundle` is provided, implementations MUST verify the `ML-DSA` signature and check `header.signedBy === signature.signerKeyId === sender.keyId` **before** decrypting.

---

## 5. Detached Signature (`open-pqc-sig-v1`)

```json
{
  "format": "open-pqc-sig-v1",
  "algorithm": "ml-dsa-87",
  "level": 1024,
  "signerKeyId": "<16 hex chars>",
  "signerFingerprint": "<64 hex chars>",
  "createdAt": "<ISO-8601 UTC>",
  "filename": "<optional string or null>",
  "sha384": "<lowercase hex SHA-384 of raw data>",
  "signature": "<ML-DSA signature bytes, base64>"
}
```

### Detached Signing Input

```text
digest       = SHA-384(rawDataBytes)
signingInput = UTF8("open-pqc-sig-v1|detached|") || digest
signature    = ML-DSA.Sign(signerPrivKey, signingInput)
```

Distinct domain-separation prefixes (`open-pqc-sig-v1|envelope|` vs. `open-pqc-sig-v1|detached|`) prevent cross-protocol signature confusion.
