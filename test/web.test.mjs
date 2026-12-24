import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from '../web/server.mjs';

test('Web UI server enforces CSP/CSRF and completes full PQC API roundtrip', async () => {
  const srv = await startServer({ port: 0, host: '127.0.0.1' });
  try {
    // 1. HTML serves strict CSP and session token meta tag
    const htmlRes = await fetch(`${srv.url}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy');
    assert.ok(csp && csp.includes("default-src 'self'"));
    const html = await htmlRes.text();
    assert.ok(html.includes(srv.sessionToken));

    // 2. Missing CSRF token rejected with 403
    const unauth = await fetch(`${srv.url}/api/info`);
    assert.equal(unauth.status, 403);

    const headers = {
      'Content-Type': 'application/json',
      'X-OpenPQC-Token': srv.sessionToken,
    };

    // 3. /api/info
    const infoRes = await fetch(`${srv.url}/api/info`, { headers: { 'X-OpenPQC-Token': srv.sessionToken } });
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.supported, true);

    // 4. /api/keygen
    const kgRes = await fetch(`${srv.url}/api/keygen`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ label: 'web-test', level: 1024, passphrase: 'web-passphrase' }),
    });
    assert.equal(kgRes.status, 200);
    const { publicBundle, privateVault } = await kgRes.json();
    assert.equal(privateVault.encrypted, true);

    // 5. /api/encrypt
    const msg = Buffer.from('hello from local web ui', 'utf8');
    const encRes = await fetch(`${srv.url}/api/encrypt`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        dataBase64: msg.toString('base64'),
        filename: 'ui.txt',
        recipientPublicBundle: publicBundle,
        signerVault: privateVault,
        signerPassphrase: 'web-passphrase',
      }),
    });
    assert.equal(encRes.status, 200);
    const { envelope } = await encRes.json();

    // 6. /api/decrypt
    const decRes = await fetch(`${srv.url}/api/decrypt`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        envelope,
        recipientPrivateVault: privateVault,
        passphrase: 'web-passphrase',
        verifySenderPublicBundle: publicBundle,
      }),
    });
    assert.equal(decRes.status, 200);
    const dec = await decRes.json();
    assert.equal(Buffer.from(dec.dataBase64, 'base64').toString('utf8'), 'hello from local web ui');
    assert.equal(dec.verifiedSigner, publicBundle.keyId);

    // 7. /api/sign & /api/verify
    const sigRes = await fetch(`${srv.url}/api/sign`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        dataBase64: msg.toString('base64'),
        filename: 'ui.txt',
        signerPrivateVault: privateVault,
        passphrase: 'web-passphrase',
      }),
    });
    assert.equal(sigRes.status, 200);
    const { signature } = await sigRes.json();

    const verRes = await fetch(`${srv.url}/api/verify`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        dataBase64: msg.toString('base64'),
        signature,
        signerPublicBundle: publicBundle,
      }),
    });
    assert.equal(verRes.status, 200);
    const ver = await verRes.json();
    assert.equal(ver.valid, true);

    // 8. /api/inspect
    const inspRes = await fetch(`${srv.url}/api/inspect`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ object: envelope }),
    });
    assert.equal(inspRes.status, 200);
    const insp = await inspRes.json();
    assert.equal(insp.type, 'encrypted-envelope');
    assert.equal(insp.signed, true);
  } finally {
    await srv.close();
  }
});
