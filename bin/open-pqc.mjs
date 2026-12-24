#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  assertPqcRuntime,
  generateIdentity,
  encryptData,
  decryptData,
  signData,
  verifyData,
  inspectObject,
} from '../src/index.mjs';
import { startServer } from '../web/server.mjs';

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(token);
    }
  }
  return { command: positionals[0] || 'help', positionals: positionals.slice(1), flags };
}

function readJson(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw);
}

function writeJson(filePath, obj, mode = 0o644) {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', { encoding: 'utf8', mode });
  try {
    fs.chmodSync(filePath, mode);
  } catch {
    // Windows NTFS ignores POSIX chmod; ignore gracefully
  }
}

function resolvePassphrase(flags, { required = false } = {}) {
  if (flags['no-passphrase']) return null;
  if (typeof flags.passphrase === 'string') return flags.passphrase;
  if (typeof flags['passphrase-env'] === 'string') {
    const val = process.env[flags['passphrase-env']];
    if (typeof val !== 'string' || val.length === 0) {
      throw new Error(`Environment variable '${flags['passphrase-env']}' is empty or not set.`);
    }
    return val;
  }
  if (required) {
    throw new Error('Passphrase required. Pass --passphrase <pw> or --passphrase-env <VAR>.');
  }
  return null;
}

function readInputData(flags) {
  const hasIn = typeof flags.in === 'string';
  const hasText = typeof flags.text === 'string';
  if (hasIn === hasText) {
    throw new Error('Specify exactly one of --in <file> or --text <message>.');
  }
  if (hasIn) {
    return {
      data: fs.readFileSync(flags.in),
      filename: path.basename(flags.in),
    };
  }
  return {
    data: Buffer.from(flags.text, 'utf8'),
    filename: null,
  };
}

function printHelp() {
  process.stdout.write(`open-pqc — Universal Post-Quantum Encryption CLI (Node.js 24+ / OpenSSL 3.5+)

Usage:
  open-pqc info
  open-pqc keygen   --out <prefix> [--label <name>] [--level 1024|768]
                    [--passphrase <pw> | --passphrase-env <VAR> | --no-passphrase]
  open-pqc encrypt  --to <recipient.pub.json> (--in <file> | --text <msg>)
                    [--out <file.pqc>] [--sign <sender.key.json>]
                    [--passphrase <pw> | --passphrase-env <VAR>]
  open-pqc decrypt  --key <recipient.key.json> --in <file.pqc>
                    [--out <file>] [--verify <sender.pub.json>]
                    [--passphrase <pw> | --passphrase-env <VAR>]
  open-pqc sign     --key <signer.key.json> (--in <file> | --text <msg>)
                    [--out <file.sig.json>] [--passphrase <pw> | --passphrase-env <VAR>]
  open-pqc verify   --pub <signer.pub.json> --sig <file.sig.json>
                    (--in <file> | --text <msg>)
  open-pqc inspect  --in <file>
  open-pqc ui       [--port 4317]
  open-pqc help
`);
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));

  if (command === 'help' || flags.help) {
    printHelp();
    return;
  }

  if (command === 'info') {
    const info = assertPqcRuntime();
    process.stdout.write(JSON.stringify(info, null, 2) + '\n');
    return;
  }

  if (command === 'keygen') {
    if (typeof flags.out !== 'string') {
      throw new Error('Missing --out <prefix>');
    }
    const label = typeof flags.label === 'string' ? flags.label : path.basename(flags.out);
    const level = flags.level ? Number(flags.level) : 1024;
    const passphrase = resolvePassphrase(flags, { required: false });

    const { publicBundle, privateVault } = generateIdentity({ label, level, passphrase });
    const pubPath = `${flags.out}.pub.json`;
    const keyPath = `${flags.out}.key.json`;

    writeJson(pubPath, publicBundle, 0o644);
    writeJson(keyPath, privateVault, 0o600);

    process.stdout.write(
      `Generated open-pqc identity (${publicBundle.suite})\n` +
        `  Key ID:      ${publicBundle.keyId}\n` +
        `  Fingerprint: ${publicBundle.fingerprint}\n` +
        `  Public key:  ${pubPath}\n` +
        `  Private key: ${keyPath} (${privateVault.encrypted ? 'scrypt+AES-256-GCM encrypted' : 'unencrypted'})\n`,
    );
    return;
  }

  if (command === 'encrypt') {
    if (typeof flags.to !== 'string') {
      throw new Error('Missing --to <recipient.pub.json>');
    }
    const recipientPub = readJson(flags.to);
    const { data, filename } = readInputData(flags);

    let signerVault = null;
    let signerPassphrase = null;
    if (typeof flags.sign === 'string') {
      signerVault = readJson(flags.sign);
      if (signerVault.encrypted) {
        signerPassphrase = resolvePassphrase(flags, { required: true });
      }
    }

    const envelope = encryptData(data, recipientPub, {
      filename,
      signerVault,
      signerPassphrase,
    });

    if (typeof flags.out === 'string') {
      writeJson(flags.out, envelope, 0o644);
      process.stdout.write(
        `Encrypted -> ${flags.out}\n` +
          `  Suite:     ${envelope.header.suite}\n` +
          `  Recipient: ${envelope.header.recipientKeyId}\n` +
          `  Signed:    ${envelope.signature ? `yes (${envelope.signature.algorithm} by ${envelope.signature.signerKeyId})` : 'no'}\n`,
      );
    } else {
      process.stdout.write(JSON.stringify(envelope, null, 2) + '\n');
    }
    return;
  }

  if (command === 'decrypt') {
    if (typeof flags.key !== 'string' || typeof flags.in !== 'string') {
      throw new Error('Missing --key <recipient.key.json> and/or --in <file.pqc>');
    }
    const vault = readJson(flags.key);
    const envelope = readJson(flags.in);
    const passphrase = vault.encrypted ? resolvePassphrase(flags, { required: true }) : null;
    const senderPub = typeof flags.verify === 'string' ? readJson(flags.verify) : null;

    const result = decryptData(envelope, vault, {
      passphrase,
      verifySenderPublicBundle: senderPub,
    });

    if (typeof flags.out === 'string') {
      const dir = path.dirname(path.resolve(flags.out));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(flags.out, result.plaintext);
      process.stdout.write(
        `Decrypted -> ${flags.out} (${result.plaintext.length} bytes)` +
          (result.verifiedSigner ? ` [verified ML-DSA signature from ${result.verifiedSigner}]` : '') +
          '\n',
      );
    } else {
      process.stdout.write(result.plaintext);
    }
    return;
  }

  if (command === 'sign') {
    if (typeof flags.key !== 'string') {
      throw new Error('Missing --key <signer.key.json>');
    }
    const vault = readJson(flags.key);
    const passphrase = vault.encrypted ? resolvePassphrase(flags, { required: true }) : null;
    const { data, filename } = readInputData(flags);

    const sigObj = signData(data, vault, { passphrase, filename });
    if (typeof flags.out === 'string') {
      writeJson(flags.out, sigObj, 0o644);
      process.stdout.write(
        `Signed -> ${flags.out} (${sigObj.algorithm} by ${sigObj.signerKeyId})\n`,
      );
    } else {
      process.stdout.write(JSON.stringify(sigObj, null, 2) + '\n');
    }
    return;
  }

  if (command === 'verify') {
    if (typeof flags.pub !== 'string' || typeof flags.sig !== 'string') {
      throw new Error('Missing --pub <signer.pub.json> and/or --sig <file.sig.json>');
    }
    const pubBundle = readJson(flags.pub);
    const sigObj = readJson(flags.sig);
    const { data } = readInputData(flags);

    const result = verifyData(data, sigObj, pubBundle);
    if (result.valid) {
      process.stdout.write(
        `VALID signature (${result.algorithm} by ${result.signerKeyId})\n`,
      );
      return;
    }
    process.stderr.write(`INVALID signature: ${result.reason}\n`);
    process.exitCode = 1;
    return;
  }

  if (command === 'inspect') {
    if (typeof flags.in !== 'string') {
      throw new Error('Missing --in <file>');
    }
    const obj = readJson(flags.in);
    const summary = inspectObject(obj);
    process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
    return;
  }

  if (command === 'ui') {
    const port = flags.port ? Number(flags.port) : 4317;
    const { url } = await startServer({ port, host: '127.0.0.1' });
    process.stdout.write(`open-pqc local Web UI running at ${url}\nPress Ctrl+C to stop.\n`);
    return;
  }

  throw new Error(`Unknown command '${command}'. Run 'open-pqc help' for usage.`);
}

main().catch((err) => {
  process.stderr.write(`Error: ${err.message}\n`);
  process.exitCode = 1;
});
