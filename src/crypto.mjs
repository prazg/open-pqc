import crypto from 'node:crypto';
import {
  PUBLIC_FORMAT,
  VAULT_FORMAT,
  ENVELOPE_FORMAT,
  SIGNATURE_FORMAT,
} from './constants.mjs';
import { assertPqcRuntime } from './runtime.mjs';
import { canonicalJson, loadPublicBundle, unlockPrivateVault } from './keys.mjs';

function toBuffer(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (typeof input === 'string') return Buffer.from(input, 'utf8');
  throw new TypeError('Input data must be a Buffer, Uint8Array, or string.');
}

function deriveHybridDek({
  ssPq,
  ssClassical,
  kemCt,
  ephPubDer,
  recipKemPubDer,
  recipX25519PubDer,
  salt,
  suite,
}) {
  const ikm = Buffer.concat([
    ssPq,
    ssClassical,
    kemCt,
    ephPubDer,
    recipKemPubDer,
    recipX25519PubDer,
  ]);
  const info = Buffer.from(`${ENVELOPE_FORMAT}|${suite}`, 'utf8');
  try {
    return Buffer.from(crypto.hkdfSync('sha384', ikm, salt, info, 32));
  } finally {
    ikm.fill(0);
  }
}

function computeEnvelopeSigningInput(aad, ciphertext, authTag) {
  const digest = crypto.createHash('sha384').update(aad).update(ciphertext).update(authTag).digest();
  return Buffer.concat([Buffer.from(`${SIGNATURE_FORMAT}|envelope|`, 'utf8'), digest]);
}

function computeDetachedSigningInput(dataBuf) {
  const digest = crypto.createHash('sha384').update(dataBuf).digest();
  return {
    sha384: digest.toString('hex'),
    signingInput: Buffer.concat([Buffer.from(`${SIGNATURE_FORMAT}|detached|`, 'utf8'), digest]),
  };
}

export function encryptData(plaintext, recipientPublicBundle, options = {}) {
  assertPqcRuntime();
  const dataBuf = toBuffer(plaintext);
  const recipient = loadPublicBundle(recipientPublicBundle);

  const {
    filename = null,
    contentType = null,
    signerVault = null,
    signerPassphrase = null,
  } = options;

  let signer = null;
  if (signerVault) {
    signer = unlockPrivateVault(signerVault, signerPassphrase);
  }

  const ephPair = crypto.generateKeyPairSync('x25519');
  const ephPubDer = ephPair.publicKey.export({ type: 'spki', format: 'der' });
  const recipKemPubDer = recipient.kemKey.export({ type: 'spki', format: 'der' });
  const recipX25519PubDer = recipient.x25519Key.export({ type: 'spki', format: 'der' });

  const ssClassical = crypto.diffieHellman({
    privateKey: ephPair.privateKey,
    publicKey: recipient.x25519Key,
  });
  const { ciphertext: kemCt, sharedKey: ssPq } = crypto.encapsulate(recipient.kemKey);

  const kdfSalt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);

  const header = {
    format: ENVELOPE_FORMAT,
    suite: recipient.suite,
    level: recipient.level,
    recipientKeyId: recipient.keyId,
    createdAt: new Date().toISOString(),
    ephX25519Pub: ephPubDer.toString('base64'),
    kemCiphertext: kemCt.toString('base64'),
    kdfSalt: kdfSalt.toString('base64'),
    iv: iv.toString('base64'),
    filename: filename ? String(filename) : null,
    contentType: contentType ? String(contentType) : null,
    signedBy: signer ? signer.keyId : null,
  };

  const aad = Buffer.from(canonicalJson(header), 'utf8');
  const dek = deriveHybridDek({
    ssPq,
    ssClassical,
    kemCt,
    ephPubDer,
    recipKemPubDer,
    recipX25519PubDer,
    salt: kdfSalt,
    suite: recipient.suite,
  });

  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(dataBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();

    let signature = null;
    if (signer) {
      const signingInput = computeEnvelopeSigningInput(aad, ciphertext, authTag);
      const sigBuf = crypto.sign(null, signingInput, signer.signKey);
      signature = {
        algorithm: signer.signAlgorithm,
        signerKeyId: signer.keyId,
        signerFingerprint: signer.fingerprint,
        value: sigBuf.toString('base64'),
      };
    }

    return {
      header,
      ciphertext: ciphertext.toString('base64'),
      authTag: authTag.toString('base64'),
      signature,
    };
  } finally {
    ssPq.fill(0);
    ssClassical.fill(0);
    dek.fill(0);
  }
}

export function decryptData(envelope, recipientPrivateVault, options = {}) {
  assertPqcRuntime();
  if (!envelope || typeof envelope !== 'object' || !envelope.header) {
    throw new Error('Invalid envelope object.');
  }
  const { header } = envelope;
  if (header.format !== ENVELOPE_FORMAT) {
    throw new Error(`Invalid envelope format: expected '${ENVELOPE_FORMAT}'.`);
  }
  if (!envelope.ciphertext && envelope.ciphertext !== '') {
    throw new Error('Envelope is missing ciphertext.');
  }
  if (!envelope.authTag) {
    throw new Error('Envelope is missing authTag.');
  }

  const { passphrase = null, verifySenderPublicBundle = null } = options;

  const aad = Buffer.from(canonicalJson(header), 'utf8');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');

  let verifiedSigner = null;
  if (verifySenderPublicBundle) {
    if (!envelope.signature || !envelope.signature.value) {
      throw new Error('Signature verification requested, but envelope is unsigned.');
    }
    const senderPub = loadPublicBundle(verifySenderPublicBundle);
    if (envelope.signature.signerKeyId !== senderPub.keyId) {
      throw new Error(
        `Envelope signerKeyId '${envelope.signature.signerKeyId}' does not match provided sender public key '${senderPub.keyId}'.`,
      );
    }
    if (header.signedBy !== senderPub.keyId) {
      throw new Error('Envelope header signedBy does not match signature signerKeyId.');
    }
    const signingInput = computeEnvelopeSigningInput(aad, ciphertext, authTag);
    const sigBuf = Buffer.from(envelope.signature.value, 'base64');
    const ok = crypto.verify(null, signingInput, senderPub.signKey, sigBuf);
    if (!ok) {
      throw new Error('Invalid ML-DSA envelope signature. Aborting decryption.');
    }
    verifiedSigner = senderPub.keyId;
  }

  const recipient = unlockPrivateVault(recipientPrivateVault, passphrase);
  if (header.recipientKeyId !== recipient.keyId) {
    throw new Error(
      `Envelope is addressed to keyId '${header.recipientKeyId}', but provided vault is '${recipient.keyId}'.`,
    );
  }
  if (header.suite !== recipient.suite) {
    throw new Error(`Suite mismatch: envelope uses '${header.suite}', vault uses '${recipient.suite}'.`);
  }

  const ephPubDer = Buffer.from(header.ephX25519Pub, 'base64');
  const kemCt = Buffer.from(header.kemCiphertext, 'base64');
  const kdfSalt = Buffer.from(header.kdfSalt, 'base64');
  const iv = Buffer.from(header.iv, 'base64');

  const ephPubKey = crypto.createPublicKey({ key: ephPubDer, format: 'der', type: 'spki' });
  const recipKemPubDer = crypto.createPublicKey(recipient.kemKey).export({ type: 'spki', format: 'der' });
  const recipX25519PubDer = crypto.createPublicKey(recipient.x25519Key).export({ type: 'spki', format: 'der' });

  const ssClassical = crypto.diffieHellman({
    privateKey: recipient.x25519Key,
    publicKey: ephPubKey,
  });
  let ssPq;
  let dek;

  try {
    ssPq = crypto.decapsulate(recipient.kemKey, kemCt);
    dek = deriveHybridDek({
      ssPq,
      ssClassical,
      kemCt,
      ephPubDer,
      recipKemPubDer,
      recipX25519PubDer,
      salt: kdfSalt,
      suite: header.suite,
    });

    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

    return {
      plaintext,
      header,
      verifiedSigner,
    };
  } catch (err) {
    throw new Error(`Decryption failed (authentication tag mismatch, wrong key, or corrupted envelope): ${err.message}`);
  } finally {
    ssClassical.fill(0);
    if (ssPq) ssPq.fill(0);
    if (dek) dek.fill(0);
  }
}

export function signData(data, signerPrivateVault, { passphrase = null, filename = null } = {}) {
  assertPqcRuntime();
  const dataBuf = toBuffer(data);
  const signer = unlockPrivateVault(signerPrivateVault, passphrase);
  const { sha384, signingInput } = computeDetachedSigningInput(dataBuf);
  const sigBuf = crypto.sign(null, signingInput, signer.signKey);

  return {
    format: SIGNATURE_FORMAT,
    algorithm: signer.signAlgorithm,
    level: signer.level,
    signerKeyId: signer.keyId,
    signerFingerprint: signer.fingerprint,
    createdAt: new Date().toISOString(),
    filename: filename ? String(filename) : null,
    sha384,
    signature: sigBuf.toString('base64'),
  };
}

export function verifyData(data, signatureObj, signerPublicBundle) {
  assertPqcRuntime();
  const dataBuf = toBuffer(data);

  if (!signatureObj || typeof signatureObj !== 'object' || signatureObj.format !== SIGNATURE_FORMAT) {
    return { valid: false, reason: `Invalid signature format: expected '${SIGNATURE_FORMAT}'.` };
  }

  let pub;
  try {
    pub = loadPublicBundle(signerPublicBundle);
  } catch (err) {
    return { valid: false, reason: err.message };
  }

  if (signatureObj.signerKeyId !== pub.keyId) {
    return {
      valid: false,
      reason: `Signature signerKeyId '${signatureObj.signerKeyId}' does not match public key '${pub.keyId}'.`,
      signerKeyId: signatureObj.signerKeyId,
      algorithm: signatureObj.algorithm,
    };
  }

  const { sha384, signingInput } = computeDetachedSigningInput(dataBuf);
  if (signatureObj.sha384 !== sha384) {
    return {
      valid: false,
      reason: 'SHA-384 digest mismatch: data has been modified.',
      signerKeyId: signatureObj.signerKeyId,
      algorithm: signatureObj.algorithm,
    };
  }

  try {
    const sigBuf = Buffer.from(signatureObj.signature, 'base64');
    const ok = crypto.verify(null, signingInput, pub.signKey, sigBuf);
    if (!ok) {
      return {
        valid: false,
        reason: 'ML-DSA cryptographic signature verification failed.',
        signerKeyId: signatureObj.signerKeyId,
        algorithm: signatureObj.algorithm,
      };
    }
    return {
      valid: true,
      signerKeyId: pub.keyId,
      signerFingerprint: pub.fingerprint,
      algorithm: pub.signAlgorithm,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `Signature verification error: ${err.message}`,
      signerKeyId: signatureObj.signerKeyId,
      algorithm: signatureObj.algorithm,
    };
  }
}

export function inspectObject(obj) {
  if (!obj || typeof obj !== 'object') {
    throw new Error('Object to inspect must be valid JSON.');
  }

  if (obj.format === PUBLIC_FORMAT) {
    return {
      type: 'public-bundle',
      format: obj.format,
      label: obj.label,
      level: obj.level,
      suite: obj.suite,
      kemAlgorithm: obj.kemAlgorithm,
      signAlgorithm: obj.signAlgorithm,
      keyId: obj.keyId,
      fingerprint: obj.fingerprint,
      createdAt: obj.createdAt,
    };
  }

  if (obj.format === VAULT_FORMAT) {
    return {
      type: 'private-vault',
      format: obj.format,
      label: obj.label,
      level: obj.level,
      suite: obj.suite,
      kemAlgorithm: obj.kemAlgorithm,
      signAlgorithm: obj.signAlgorithm,
      keyId: obj.keyId,
      fingerprint: obj.fingerprint,
      encrypted: Boolean(obj.encrypted),
      kdf: obj.encrypted ? obj.vault?.kdf : null,
      createdAt: obj.createdAt,
    };
  }

  if (obj.header && obj.header.format === ENVELOPE_FORMAT) {
    const ctBytes = Buffer.from(obj.ciphertext || '', 'base64').length;
    const kemCtBytes = Buffer.from(obj.header.kemCiphertext || '', 'base64').length;
    return {
      type: 'encrypted-envelope',
      format: obj.header.format,
      suite: obj.header.suite,
      level: obj.header.level,
      recipientKeyId: obj.header.recipientKeyId,
      filename: obj.header.filename,
      contentType: obj.header.contentType,
      createdAt: obj.header.createdAt,
      ciphertextBytes: ctBytes,
      kemCiphertextBytes: kemCtBytes,
      signed: Boolean(obj.signature && obj.signature.value),
      signedBy: obj.signature?.signerKeyId || null,
      signatureAlgorithm: obj.signature?.algorithm || null,
    };
  }

  if (obj.format === SIGNATURE_FORMAT) {
    return {
      type: 'detached-signature',
      format: obj.format,
      algorithm: obj.algorithm,
      level: obj.level,
      signerKeyId: obj.signerKeyId,
      signerFingerprint: obj.signerFingerprint,
      filename: obj.filename,
      sha384: obj.sha384,
      createdAt: obj.createdAt,
    };
  }

  throw new Error('Unrecognized open-pqc JSON format.');
}
