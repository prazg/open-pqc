import crypto from 'node:crypto';
import {
  PUBLIC_FORMAT,
  VAULT_FORMAT,
  SCRYPT_PARAMS,
  getLevelPreset,
} from './constants.mjs';
import { assertPqcRuntime } from './runtime.mjs';

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
  return `{${entries.join(',')}}`;
}

function computeFingerprint(publicKeys) {
  const canonical = canonicalJson({
    kem: publicKeys.kem,
    sign: publicKeys.sign,
    x25519: publicKeys.x25519,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function deriveVaultKey(passphrase, salt, params = SCRYPT_PARAMS) {
  return crypto.scryptSync(Buffer.from(passphrase, 'utf8'), salt, 32, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: params.maxmem,
  });
}

export function generateIdentity({ label = 'default', level = 1024, passphrase = null } = {}) {
  assertPqcRuntime();
  const preset = getLevelPreset(level);
  const createdAt = new Date().toISOString();

  const kemPair = crypto.generateKeyPairSync(preset.kem);
  const x25519Pair = crypto.generateKeyPairSync('x25519');
  const signPair = crypto.generateKeyPairSync(preset.dsa);

  const publicKeys = {
    kem: kemPair.publicKey.export({ type: 'spki', format: 'pem' }),
    x25519: x25519Pair.publicKey.export({ type: 'spki', format: 'pem' }),
    sign: signPair.publicKey.export({ type: 'spki', format: 'pem' }),
  };

  const privateKeys = {
    kem: kemPair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    x25519: x25519Pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    sign: signPair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };

  const fingerprint = computeFingerprint(publicKeys);
  const keyId = fingerprint.slice(0, 16);

  const publicBundle = {
    format: PUBLIC_FORMAT,
    label: String(label || 'default'),
    level: preset.level,
    suite: preset.suite,
    kemAlgorithm: preset.kem,
    signAlgorithm: preset.dsa,
    createdAt,
    keyId,
    fingerprint,
    publicKeys,
  };

  const usePassphrase = typeof passphrase === 'string' && passphrase.length > 0;
  let privateVault;

  if (usePassphrase) {
    const salt = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const aad = Buffer.from(`${VAULT_FORMAT}:${keyId}`, 'utf8');
    const derivedKey = deriveVaultKey(passphrase, salt, SCRYPT_PARAMS);
    const payload = Buffer.from(JSON.stringify(privateKeys), 'utf8');

    try {
      const cipher = crypto.createCipheriv('aes-256-gcm', derivedKey, iv);
      cipher.setAAD(aad);
      const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
      const authTag = cipher.getAuthTag();

      privateVault = {
        format: VAULT_FORMAT,
        label: String(label || 'default'),
        level: preset.level,
        suite: preset.suite,
        kemAlgorithm: preset.kem,
        signAlgorithm: preset.dsa,
        createdAt,
        keyId,
        fingerprint,
        encrypted: true,
        vault: {
          kdf: 'scrypt',
          params: { N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
          salt: salt.toString('base64'),
          iv: iv.toString('base64'),
          authTag: authTag.toString('base64'),
          ciphertext: ciphertext.toString('base64'),
        },
      };
    } finally {
      derivedKey.fill(0);
      payload.fill(0);
    }
  } else {
    privateVault = {
      format: VAULT_FORMAT,
      label: String(label || 'default'),
      level: preset.level,
      suite: preset.suite,
      kemAlgorithm: preset.kem,
      signAlgorithm: preset.dsa,
      createdAt,
      keyId,
      fingerprint,
      encrypted: false,
      privateKeys,
    };
  }

  return { publicBundle, privateVault };
}

export function loadPublicBundle(publicBundle) {
  if (!publicBundle || typeof publicBundle !== 'object') {
    throw new Error('Public bundle must be a JSON object.');
  }
  if (publicBundle.format !== PUBLIC_FORMAT) {
    throw new Error(`Invalid public bundle format: expected '${PUBLIC_FORMAT}'.`);
  }
  const preset = getLevelPreset(publicBundle.level);
  const { publicKeys } = publicBundle;
  if (!publicKeys || !publicKeys.kem || !publicKeys.x25519 || !publicKeys.sign) {
    throw new Error('Public bundle is missing one or more required publicKeys (kem, x25519, sign).');
  }

  const computedFp = computeFingerprint(publicKeys);
  if (publicBundle.fingerprint !== computedFp) {
    throw new Error('Public bundle integrity check failed: fingerprint mismatch.');
  }
  if (publicBundle.keyId !== computedFp.slice(0, 16)) {
    throw new Error('Public bundle integrity check failed: keyId mismatch.');
  }

  const kemKey = crypto.createPublicKey(publicKeys.kem);
  const x25519Key = crypto.createPublicKey(publicKeys.x25519);
  const signKey = crypto.createPublicKey(publicKeys.sign);

  if (kemKey.asymmetricKeyType !== preset.kem) {
    throw new Error(`Public KEM key type '${kemKey.asymmetricKeyType}' does not match preset '${preset.kem}'.`);
  }
  if (x25519Key.asymmetricKeyType !== 'x25519') {
    throw new Error(`Public classical key type '${x25519Key.asymmetricKeyType}' must be 'x25519'.`);
  }
  if (signKey.asymmetricKeyType !== preset.dsa) {
    throw new Error(`Public signing key type '${signKey.asymmetricKeyType}' does not match preset '${preset.dsa}'.`);
  }

  return {
    keyId: publicBundle.keyId,
    fingerprint: publicBundle.fingerprint,
    label: publicBundle.label,
    level: preset.level,
    suite: preset.suite,
    kemAlgorithm: preset.kem,
    signAlgorithm: preset.dsa,
    kemKey,
    x25519Key,
    signKey,
  };
}

export function unlockPrivateVault(privateVault, passphrase = null) {
  if (!privateVault || typeof privateVault !== 'object') {
    throw new Error('Private vault must be a JSON object.');
  }
  if (privateVault.format !== VAULT_FORMAT) {
    throw new Error(`Invalid private vault format: expected '${VAULT_FORMAT}'.`);
  }
  const preset = getLevelPreset(privateVault.level);
  let privateKeys;

  if (privateVault.encrypted) {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new Error('Passphrase required to unlock encrypted private vault.');
    }
    const v = privateVault.vault;
    if (!v || v.kdf !== 'scrypt' || !v.salt || !v.iv || !v.authTag || !v.ciphertext) {
      throw new Error('Encrypted private vault is malformed.');
    }

    const salt = Buffer.from(v.salt, 'base64');
    const iv = Buffer.from(v.iv, 'base64');
    const authTag = Buffer.from(v.authTag, 'base64');
    const ciphertext = Buffer.from(v.ciphertext, 'base64');
    const aad = Buffer.from(`${VAULT_FORMAT}:${privateVault.keyId}`, 'utf8');
    const params = {
      N: v.params?.N || SCRYPT_PARAMS.N,
      r: v.params?.r || SCRYPT_PARAMS.r,
      p: v.params?.p || SCRYPT_PARAMS.p,
      maxmem: SCRYPT_PARAMS.maxmem,
    };

    const derivedKey = deriveVaultKey(passphrase, salt, params);
    let decrypted;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', derivedKey, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(authTag);
      decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      privateKeys = JSON.parse(decrypted.toString('utf8'));
    } catch {
      throw new Error('Failed to unlock private vault: wrong passphrase or tampered vault.');
    } finally {
      derivedKey.fill(0);
      if (decrypted) decrypted.fill(0);
    }
  } else {
    privateKeys = privateVault.privateKeys;
  }

  if (!privateKeys || !privateKeys.kem || !privateKeys.x25519 || !privateKeys.sign) {
    throw new Error('Unlocked private vault is missing required privateKeys (kem, x25519, sign).');
  }

  const kemKey = crypto.createPrivateKey(privateKeys.kem);
  const x25519Key = crypto.createPrivateKey(privateKeys.x25519);
  const signKey = crypto.createPrivateKey(privateKeys.sign);

  if (kemKey.asymmetricKeyType !== preset.kem) {
    throw new Error(`Private KEM key type '${kemKey.asymmetricKeyType}' does not match preset '${preset.kem}'.`);
  }
  if (x25519Key.asymmetricKeyType !== 'x25519') {
    throw new Error(`Private classical key type '${x25519Key.asymmetricKeyType}' must be 'x25519'.`);
  }
  if (signKey.asymmetricKeyType !== preset.dsa) {
    throw new Error(`Private signing key type '${signKey.asymmetricKeyType}' does not match preset '${preset.dsa}'.`);
  }

  return {
    keyId: privateVault.keyId,
    fingerprint: privateVault.fingerprint,
    label: privateVault.label,
    level: preset.level,
    suite: preset.suite,
    kemAlgorithm: preset.kem,
    signAlgorithm: preset.dsa,
    kemKey,
    x25519Key,
    signKey,
    privateKeys,
  };
}
