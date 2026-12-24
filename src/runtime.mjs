import crypto from 'node:crypto';

export function assertPqcRuntime() {
  const nodeVersion = process.version;
  const opensslVersion = process.versions.openssl || 'unknown';

  if (typeof crypto.encapsulate !== 'function' || typeof crypto.decapsulate !== 'function') {
    throw new Error(
      `Unsupported runtime: Node.js ${nodeVersion} (OpenSSL ${opensslVersion}) lacks native crypto.encapsulate/decapsulate. Upgrade to Node.js 24+ (OpenSSL 3.5+).`,
    );
  }

  const algorithms = ['ml-kem-1024', 'ml-kem-768', 'ml-dsa-87', 'ml-dsa-65', 'x25519'];
  for (const alg of algorithms) {
    try {
      crypto.generateKeyPairSync(alg);
    } catch (err) {
      throw new Error(
        `Runtime algorithm check failed for '${alg}' on Node.js ${nodeVersion} (OpenSSL ${opensslVersion}): ${err.message}. Upgrade to Node.js 24+ (OpenSSL 3.5+).`,
      );
    }
  }

  return {
    nodeVersion,
    opensslVersion,
    supported: true,
    algorithms,
    standards: {
      kem: 'NIST FIPS 203 (ML-KEM-1024 / ML-KEM-768)',
      classical: 'RFC 7748 (X25519)',
      signatures: 'NIST FIPS 204 (ML-DSA-87 / ML-DSA-65)',
      aead: 'NIST SP 800-38D (AES-256-GCM)',
      kdf: 'RFC 5869 (HKDF-SHA384)',
      vaultKdf: 'RFC 7914 (scrypt)',
    },
  };
}
