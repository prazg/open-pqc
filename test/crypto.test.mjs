import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  assertPqcRuntime,
  generateIdentity,
  loadPublicBundle,
  unlockPrivateVault,
  encryptData,
  decryptData,
  signData,
  verifyData,
  inspectObject,
} from '../src/index.mjs';

function flipOneByteBase64(b64) {
  const buf = Buffer.from(b64, 'base64');
  buf[Math.floor(buf.length / 2)] ^= 0x01;
  return buf.toString('base64');
}

test('runtime supports OpenSSL 3.5+ native FIPS 203/204', () => {
  const info = assertPqcRuntime();
  assert.equal(info.supported, true);
  assert.ok(info.algorithms.includes('ml-kem-1024'));
  assert.ok(info.algorithms.includes('ml-dsa-87'));
});

for (const level of [1024, 768]) {
  test(`identity generation, encrypted vault, and roundtrip (level ${level})`, () => {
    const pass = `correct-horse-battery-staple-${level}`;
    const alice = generateIdentity({ label: `alice-${level}`, level, passphrase: pass });

    assert.equal(alice.publicBundle.level, level);
    assert.equal(alice.privateVault.encrypted, true);
    assert.equal(alice.privateVault.privateKeys, undefined);

    // Public bundle integrity check
    const loadedPub = loadPublicBundle(alice.publicBundle);
    assert.equal(loadedPub.keyId, alice.publicBundle.keyId);

    // Wrong passphrase rejected
    assert.throws(() => unlockPrivateVault(alice.privateVault, 'wrong-passphrase'), /wrong passphrase|tampered/i);

    // Tampered vault rejected
    const tamperedVault = structuredClone(alice.privateVault);
    tamperedVault.vault.ciphertext = flipOneByteBase64(tamperedVault.vault.ciphertext);
    assert.throws(() => unlockPrivateVault(tamperedVault, pass), /wrong passphrase|tampered/i);

    // Missing passphrase rejected
    assert.throws(() => unlockPrivateVault(alice.privateVault), /passphrase required/i);

    // Text roundtrip
    const env = encryptData('Hello post-quantum world!', alice.publicBundle, { filename: 'hello.txt' });
    const dec = decryptData(env, alice.privateVault, { passphrase: pass });
    assert.equal(dec.plaintext.toString('utf8'), 'Hello post-quantum world!');
    assert.equal(dec.header.filename, 'hello.txt');

    // Empty plaintext roundtrip
    const emptyEnv = encryptData(Buffer.alloc(0), alice.publicBundle);
    const emptyDec = decryptData(emptyEnv, alice.privateVault, { passphrase: pass });
    assert.equal(emptyDec.plaintext.length, 0);

    // 1 MB random binary roundtrip
    const big = crypto.randomBytes(1024 * 1024);
    const bigEnv = encryptData(big, alice.publicBundle, { filename: 'big.bin' });
    const bigDec = decryptData(bigEnv, alice.privateVault, { passphrase: pass });
    assert.ok(bigDec.plaintext.equals(big));
  });
}

test('tamper detection across every envelope component and wrong recipient', () => {
  const alice = generateIdentity({ label: 'alice', level: 1024, passphrase: 'pw-a' });
  const bob = generateIdentity({ label: 'bob', level: 1024, passphrase: 'pw-b' });

  const env = encryptData('top secret payload', alice.publicBundle, { filename: 'secret.txt' });

  // Wrong recipient
  assert.throws(() => decryptData(env, bob.privateVault, { passphrase: 'pw-b' }), /addressed to keyId/i);

  // Tamper ciphertext
  const tCt = structuredClone(env);
  tCt.ciphertext = flipOneByteBase64(tCt.ciphertext);
  assert.throws(() => decryptData(tCt, alice.privateVault, { passphrase: 'pw-a' }));

  // Tamper authTag
  const tTag = structuredClone(env);
  tTag.authTag = flipOneByteBase64(tTag.authTag);
  assert.throws(() => decryptData(tTag, alice.privateVault, { passphrase: 'pw-a' }));

  // Tamper kemCiphertext (ML-KEM implicit rejection changes derived DEK -> GCM tag fails)
  const tKem = structuredClone(env);
  tKem.header.kemCiphertext = flipOneByteBase64(tKem.header.kemCiphertext);
  assert.throws(() => decryptData(tKem, alice.privateVault, { passphrase: 'pw-a' }));

  // Tamper kdfSalt
  const tSalt = structuredClone(env);
  tSalt.header.kdfSalt = flipOneByteBase64(tSalt.header.kdfSalt);
  assert.throws(() => decryptData(tSalt, alice.privateVault, { passphrase: 'pw-a' }));

  // Tamper AAD metadata (filename)
  const tFile = structuredClone(env);
  tFile.header.filename = 'evil.exe';
  assert.throws(() => decryptData(tFile, alice.privateVault, { passphrase: 'pw-a' }));

  // Tamper public bundle fingerprint check
  const tPub = structuredClone(alice.publicBundle);
  tPub.publicKeys.x25519 = bob.publicBundle.publicKeys.x25519;
  assert.throws(() => loadPublicBundle(tPub), /fingerprint mismatch/i);
});

test('encrypt+sign and detached ML-DSA-87 sign/verify reject tampering', () => {
  const alice = generateIdentity({ label: 'alice', level: 1024 });
  const bob = generateIdentity({ label: 'bob', level: 1024, passphrase: 'bob-pw' });

  // Signed envelope
  const signedEnv = encryptData('authentic message', alice.publicBundle, {
    filename: 'auth.txt',
    signerVault: bob.privateVault,
    signerPassphrase: 'bob-pw',
  });
  const decOk = decryptData(signedEnv, alice.privateVault, {
    verifySenderPublicBundle: bob.publicBundle,
  });
  assert.equal(decOk.plaintext.toString('utf8'), 'authentic message');
  assert.equal(decOk.verifiedSigner, bob.publicBundle.keyId);

  // Forged signature rejected BEFORE decryption
  const forged = structuredClone(signedEnv);
  forged.signature.value = flipOneByteBase64(forged.signature.value);
  assert.throws(
    () => decryptData(forged, alice.privateVault, { verifySenderPublicBundle: bob.publicBundle }),
    /Invalid ML-DSA envelope signature/i,
  );

  // Unsigned envelope rejected when sender verification is required
  const unsigned = encryptData('no sig', alice.publicBundle);
  assert.throws(
    () => decryptData(unsigned, alice.privateVault, { verifySenderPublicBundle: bob.publicBundle }),
    /unsigned/i,
  );

  // Detached signature
  const doc = Buffer.from('release-artifact-v1.0.0', 'utf8');
  const sig = signData(doc, bob.privateVault, { passphrase: 'bob-pw', filename: 'release.bin' });
  const vOk = verifyData(doc, sig, bob.publicBundle);
  assert.equal(vOk.valid, true);
  assert.equal(vOk.algorithm, 'ml-dsa-87');

  const vBadData = verifyData(Buffer.from('release-artifact-v1.0.1', 'utf8'), sig, bob.publicBundle);
  assert.equal(vBadData.valid, false);

  const vWrongKey = verifyData(doc, sig, alice.publicBundle);
  assert.equal(vWrongKey.valid, false);

  const badSig = structuredClone(sig);
  badSig.signature = flipOneByteBase64(badSig.signature);
  assert.equal(verifyData(doc, badSig, bob.publicBundle).valid, false);

  // Inspect helper
  assert.equal(inspectObject(alice.publicBundle).type, 'public-bundle');
  assert.equal(inspectObject(bob.privateVault).type, 'private-vault');
  assert.equal(inspectObject(signedEnv).type, 'encrypted-envelope');
  assert.equal(inspectObject(signedEnv).signed, true);
  assert.equal(inspectObject(sig).type, 'detached-signature');
});
