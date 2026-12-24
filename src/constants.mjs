export const PUBLIC_FORMAT = 'open-pqc-public-v1';
export const VAULT_FORMAT = 'open-pqc-vault-v1';
export const ENVELOPE_FORMAT = 'open-pqc-envelope-v1';
export const SIGNATURE_FORMAT = 'open-pqc-sig-v1';

export const SECURITY_LEVELS = Object.freeze({
  1024: Object.freeze({
    level: 1024,
    kem: 'ml-kem-1024',
    dsa: 'ml-dsa-87',
    suite: 'X25519+ML-KEM-1024/HKDF-SHA384/AES-256-GCM',
    nistCategory: 5,
  }),
  768: Object.freeze({
    level: 768,
    kem: 'ml-kem-768',
    dsa: 'ml-dsa-65',
    suite: 'X25519+ML-KEM-768/HKDF-SHA384/AES-256-GCM',
    nistCategory: 3,
  }),
});

export const SCRYPT_PARAMS = Object.freeze({
  N: 32768,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
});

export function getLevelPreset(level = 1024) {
  const numeric = Number(level);
  const preset = SECURITY_LEVELS[numeric];
  if (!preset) {
    throw new Error(`Unsupported security level: ${level}. Supported levels: 1024, 768.`);
  }
  return preset;
}
