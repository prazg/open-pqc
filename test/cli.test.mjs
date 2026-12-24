import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI = path.resolve(__dirname, '../bin/open-pqc.mjs');

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

test('CLI end-to-end workflow: info, keygen, encrypt, decrypt, sign, verify, inspect', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'open-pqc-cli-'));
  try {
    // 1. info
    const infoRes = runCli(['info']);
    assert.equal(infoRes.status, 0, infoRes.stderr);
    const info = JSON.parse(infoRes.stdout);
    assert.equal(info.supported, true);

    // 2. keygen (Alice with env passphrase, Bob unencrypted)
    const alicePrefix = path.join(tmp, 'alice');
    const bobPrefix = path.join(tmp, 'bob');
    const kgAlice = runCli(
      ['keygen', '--out', alicePrefix, '--label', 'alice', '--passphrase-env', 'TEST_PW'],
      { TEST_PW: 'super-secret-alice' },
    );
    assert.equal(kgAlice.status, 0, kgAlice.stderr);

    const kgBob = runCli(['keygen', '--out', bobPrefix, '--label', 'bob', '--no-passphrase']);
    assert.equal(kgBob.status, 0, kgBob.stderr);

    // 3. encrypt file with signature
    const inputFile = path.join(tmp, 'message.txt');
    const envFile = path.join(tmp, 'message.txt.pqc');
    const outFile = path.join(tmp, 'decrypted.txt');
    fs.writeFileSync(inputFile, 'Universal post-quantum encryption for all!', 'utf8');

    const encRes = runCli([
      'encrypt',
      '--to', `${alicePrefix}.pub.json`,
      '--in', inputFile,
      '--out', envFile,
      '--sign', `${bobPrefix}.key.json`,
    ]);
    assert.equal(encRes.status, 0, encRes.stderr);

    // 4. inspect
    const inspRes = runCli(['inspect', '--in', envFile]);
    assert.equal(inspRes.status, 0, inspRes.stderr);
    const summary = JSON.parse(inspRes.stdout);
    assert.equal(summary.type, 'encrypted-envelope');
    assert.equal(summary.signed, true);

    // 5. decrypt with wrong passphrase -> fails
    const decBad = runCli(
      ['decrypt', '--key', `${alicePrefix}.key.json`, '--in', envFile, '--out', outFile, '--passphrase-env', 'TEST_PW'],
      { TEST_PW: 'wrong' },
    );
    assert.notEqual(decBad.status, 0);

    // 6. decrypt with correct passphrase and sender verification -> succeeds
    const decOk = runCli(
      [
        'decrypt',
        '--key', `${alicePrefix}.key.json`,
        '--in', envFile,
        '--out', outFile,
        '--verify', `${bobPrefix}.pub.json`,
        '--passphrase-env', 'TEST_PW',
      ],
      { TEST_PW: 'super-secret-alice' },
    );
    assert.equal(decOk.status, 0, decOk.stderr);
    assert.equal(fs.readFileSync(outFile, 'utf8'), 'Universal post-quantum encryption for all!');

    // 7. sign & verify detached signature
    const sigFile = path.join(tmp, 'message.sig.json');
    const signRes = runCli(['sign', '--key', `${bobPrefix}.key.json`, '--in', inputFile, '--out', sigFile]);
    assert.equal(signRes.status, 0, signRes.stderr);

    const verOk = runCli(['verify', '--pub', `${bobPrefix}.pub.json`, '--sig', sigFile, '--in', inputFile]);
    assert.equal(verOk.status, 0, verOk.stderr);

    // Modify file -> verify fails with non-zero exit code
    fs.writeFileSync(inputFile, 'Tampered!', 'utf8');
    const verBad = runCli(['verify', '--pub', `${bobPrefix}.pub.json`, '--sig', sigFile, '--in', inputFile]);
    assert.equal(verBad.status, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
