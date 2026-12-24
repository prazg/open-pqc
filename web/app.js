(() => {
  const tokenMeta = document.querySelector('meta[name="open-pqc-token"]');
  const csrfToken = tokenMeta ? tokenMeta.getAttribute('content') : '';

  const state = {
    pubBundle: null,
    privVault: null,
    lastEnvelope: null,
    lastDecryptedBytes: null,
    lastDecryptedFilename: 'decrypted.bin',
    lastSignature: null,
  };

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = isError ? 'toast err' : 'toast ok';
  }

  async function api(route, method = 'GET', payload = null) {
    const headers = { 'X-OpenPQC-Token': csrfToken };
    const opts = { method, headers };
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(payload);
    }
    const res = await fetch(route, opts);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function bytesToBase64(uint8) {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < uint8.length; i += chunkSize) {
      binary += String.fromCharCode(...uint8.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function downloadJson(obj, filename) {
    downloadBlob(new Blob([JSON.stringify(obj, null, 2) + '\n'], { type: 'application/json' }), filename);
  }

  async function readSourceData(textId, fileId) {
    const fileInput = document.getElementById(fileId);
    if (fileInput && fileInput.files && fileInput.files.length > 0) {
      const f = fileInput.files[0];
      const buf = new Uint8Array(await f.arrayBuffer());
      return { dataBase64: bytesToBase64(buf), filename: f.name, contentType: f.type || null };
    }
    const text = document.getElementById(textId).value;
    const buf = new TextEncoder().encode(text);
    return { dataBase64: bytesToBase64(buf), filename: null, contentType: 'text/plain; charset=utf-8' };
  }

  // Tab navigation
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.panel').forEach((p) => p.classList.add('hidden'));
      btn.classList.add('active');
      document.getElementById(`tab-${btn.dataset.tab}`).classList.remove('hidden');
    });
  });

  // Load runtime status
  api('/api/info')
    .then((info) => {
      const badge = document.getElementById('runtime-badge');
      badge.textContent = `Node ${info.nodeVersion} · OpenSSL ${info.opensslVersion} · FIPS 203/204 Ready`;
      badge.className = 'badge badge-ok';
    })
    .catch((err) => {
      const badge = document.getElementById('runtime-badge');
      badge.textContent = `Runtime error: ${err.message}`;
      badge.className = 'badge badge-err';
    });

  // Key generation
  document.getElementById('btn-keygen').addEventListener('click', async () => {
    try {
      const label = document.getElementById('kg-label').value.trim() || 'default';
      const level = Number(document.getElementById('kg-level').value);
      const passphrase = document.getElementById('kg-pass').value || null;
      const result = await api('/api/keygen', 'POST', { label, level, passphrase });

      state.pubBundle = result.publicBundle;
      state.privVault = result.privateVault;

      document.getElementById('kg-pub-out').value = JSON.stringify(result.publicBundle, null, 2);
      document.getElementById('kg-key-out').value = JSON.stringify(result.privateVault, null, 2);
      document.getElementById('btn-dl-pub').disabled = false;
      document.getElementById('btn-dl-key').disabled = false;

      // Auto-populate forms for quick workflow
      document.getElementById('enc-pub').value = JSON.stringify(result.publicBundle, null, 2);
      document.getElementById('dec-key').value = JSON.stringify(result.privateVault, null, 2);
      document.getElementById('sig-key').value = JSON.stringify(result.privateVault, null, 2);
      document.getElementById('ver-pub').value = JSON.stringify(result.publicBundle, null, 2);

      const meta = document.getElementById('kg-meta');
      meta.textContent = `Key ID: ${result.publicBundle.keyId} | Fingerprint: ${result.publicBundle.fingerprint} | Vault encrypted: ${result.privateVault.encrypted ? 'yes (scrypt + AES-256-GCM)' : 'no'}`;
      meta.className = 'meta ok';
      showToast(`Generated ${result.publicBundle.suite} identity (${result.publicBundle.keyId}).`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('btn-dl-pub').addEventListener('click', () => {
    if (state.pubBundle) downloadJson(state.pubBundle, `${state.pubBundle.label}.pub.json`);
  });

  document.getElementById('btn-dl-key').addEventListener('click', () => {
    if (state.privVault) downloadJson(state.privVault, `${state.privVault.label}.key.json`);
  });

  // Encrypt
  document.getElementById('btn-encrypt').addEventListener('click', async () => {
    try {
      const recipientPublicBundle = JSON.parse(document.getElementById('enc-pub').value);
      const src = await readSourceData('enc-text', 'enc-file');
      const signRaw = document.getElementById('enc-sign-key').value.trim();
      const signerVault = signRaw ? JSON.parse(signRaw) : null;
      const signerPassphrase = document.getElementById('enc-sign-pass').value || null;

      const { envelope } = await api('/api/encrypt', 'POST', {
        ...src,
        recipientPublicBundle,
        signerVault,
        signerPassphrase,
      });

      state.lastEnvelope = envelope;
      document.getElementById('enc-out').value = JSON.stringify(envelope, null, 2);
      document.getElementById('dec-env').value = JSON.stringify(envelope, null, 2);
      document.getElementById('btn-dl-env').disabled = false;
      showToast(`Encrypted with ${envelope.header.suite}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('btn-dl-env').addEventListener('click', () => {
    if (!state.lastEnvelope) return;
    const base = state.lastEnvelope.header.filename || 'message';
    downloadJson(state.lastEnvelope, `${base}.pqc`);
  });

  // Decrypt
  document.getElementById('btn-decrypt').addEventListener('click', async () => {
    try {
      const envelope = JSON.parse(document.getElementById('dec-env').value);
      const recipientPrivateVault = JSON.parse(document.getElementById('dec-key').value);
      const passphrase = document.getElementById('dec-pass').value || null;
      const verifyRaw = document.getElementById('dec-verify-pub').value.trim();
      const verifySenderPublicBundle = verifyRaw ? JSON.parse(verifyRaw) : null;

      const res = await api('/api/decrypt', 'POST', {
        envelope,
        recipientPrivateVault,
        passphrase,
        verifySenderPublicBundle,
      });

      const bytes = base64ToBytes(res.dataBase64);
      state.lastDecryptedBytes = bytes;
      state.lastDecryptedFilename = res.header.filename || 'decrypted.bin';

      const preview = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 65536));
      document.getElementById('dec-out').value = preview;
      document.getElementById('btn-dl-dec').disabled = false;

      const meta = document.getElementById('dec-meta');
      meta.textContent = `Decrypted ${bytes.length} bytes (${res.header.suite})` +
        (res.verifiedSigner ? ` · ML-DSA verified signer: ${res.verifiedSigner}` : '');
      meta.className = 'meta ok';
      showToast('Decryption succeeded.');
    } catch (err) {
      const meta = document.getElementById('dec-meta');
      meta.textContent = err.message;
      meta.className = 'meta err';
      showToast(err.message, true);
    }
  });

  document.getElementById('btn-dl-dec').addEventListener('click', () => {
    if (state.lastDecryptedBytes) {
      downloadBlob(new Blob([state.lastDecryptedBytes]), state.lastDecryptedFilename);
    }
  });

  // Sign
  document.getElementById('btn-sign').addEventListener('click', async () => {
    try {
      const src = await readSourceData('sig-text', 'sig-file');
      const signerPrivateVault = JSON.parse(document.getElementById('sig-key').value);
      const passphrase = document.getElementById('sig-pass').value || null;
      const { signature } = await api('/api/sign', 'POST', {
        dataBase64: src.dataBase64,
        filename: src.filename,
        signerPrivateVault,
        passphrase,
      });

      state.lastSignature = signature;
      document.getElementById('sig-out').value = JSON.stringify(signature, null, 2);
      document.getElementById('ver-sig').value = JSON.stringify(signature, null, 2);
      document.getElementById('btn-dl-sig').disabled = false;
      showToast(`Signed with ${signature.algorithm}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('btn-dl-sig').addEventListener('click', () => {
    if (!state.lastSignature) return;
    const base = state.lastSignature.filename || 'message';
    downloadJson(state.lastSignature, `${base}.sig.json`);
  });

  // Verify
  document.getElementById('btn-verify').addEventListener('click', async () => {
    try {
      const src = await readSourceData('ver-text', 'ver-file');
      const signature = JSON.parse(document.getElementById('ver-sig').value);
      const signerPublicBundle = JSON.parse(document.getElementById('ver-pub').value);
      const res = await api('/api/verify', 'POST', {
        dataBase64: src.dataBase64,
        signature,
        signerPublicBundle,
      });

      const el = document.getElementById('ver-result');
      if (res.valid) {
        el.textContent = `VALID signature (${res.algorithm} by ${res.signerKeyId})`;
        el.className = 'meta ok';
        showToast('Signature is VALID.');
      } else {
        el.textContent = `INVALID signature: ${res.reason}`;
        el.className = 'meta err';
        showToast('Signature is INVALID.', true);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Inspect
  document.getElementById('btn-inspect').addEventListener('click', async () => {
    try {
      const object = JSON.parse(document.getElementById('insp-in').value);
      const summary = await api('/api/inspect', 'POST', { object });
      const out = document.getElementById('insp-out');
      out.textContent = JSON.stringify(summary, null, 2);
      out.classList.remove('hidden');
      showToast(`Inspected ${summary.type}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });
})();
