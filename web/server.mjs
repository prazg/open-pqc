import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertPqcRuntime,
  generateIdentity,
  encryptData,
  decryptData,
  signData,
  verifyData,
  inspectObject,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MAX_BODY_BYTES = 25 * 1024 * 1024; // 25 MB

const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

function isAllowedHost(hostHeader) {
  if (!hostHeader) return false;
  const host = hostHeader.split(':')[0].toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        const err = new Error('Request payload exceeds 25 MB limit.');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text.length > 0 ? JSON.parse(text) : {});
      } catch {
        const err = new Error('Invalid JSON request body.');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function checkToken(req, expectedToken) {
  const supplied = req.headers['x-openpqc-token'];
  if (typeof supplied !== 'string' || supplied.length !== expectedToken.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(supplied, 'utf8'), Buffer.from(expectedToken, 'utf8'));
}

export function startServer({ port = 4317, host = '127.0.0.1' } = {}) {
  const sessionToken = crypto.randomBytes(32).toString('hex');
  const indexTemplate = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const stylesCss = fs.readFileSync(path.join(__dirname, 'styles.css'), 'utf8');
  const appJs = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');

  const server = http.createServer(async (req, res) => {
    try {
      if (!isAllowedHost(req.headers.host)) {
        sendJson(res, 403, { error: 'Forbidden Host header (localhost only).' });
        return;
      }

      const urlObj = new URL(req.url || '/', `http://${req.headers.host}`);
      const pathname = urlObj.pathname;

      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const html = indexTemplate.replace('__OPEN_PQC_TOKEN__', sessionToken);
        const buf = Buffer.from(html, 'utf8');
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (req.method === 'GET' && pathname === '/styles.css') {
        const buf = Buffer.from(stylesCss, 'utf8');
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/css; charset=utf-8',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (req.method === 'GET' && pathname === '/app.js') {
        const buf = Buffer.from(appJs, 'utf8');
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/javascript; charset=utf-8',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (pathname.startsWith('/api/')) {
        if (!checkToken(req, sessionToken)) {
          sendJson(res, 403, { error: 'Missing or invalid X-OpenPQC-Token.' });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/info') {
          sendJson(res, 200, assertPqcRuntime());
          return;
        }

        if (req.method === 'POST' && pathname === '/api/keygen') {
          const body = await readJsonBody(req);
          const identity = generateIdentity({
            label: body.label || 'default',
            level: body.level || 1024,
            passphrase: body.passphrase || null,
          });
          sendJson(res, 200, identity);
          return;
        }

        if (req.method === 'POST' && pathname === '/api/encrypt') {
          const body = await readJsonBody(req);
          if (typeof body.dataBase64 !== 'string') {
            sendJson(res, 400, { error: 'Missing dataBase64 field.' });
            return;
          }
          const plaintext = Buffer.from(body.dataBase64, 'base64');
          const envelope = encryptData(plaintext, body.recipientPublicBundle, {
            filename: body.filename || null,
            contentType: body.contentType || null,
            signerVault: body.signerVault || null,
            signerPassphrase: body.signerPassphrase || null,
          });
          sendJson(res, 200, { envelope });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/decrypt') {
          const body = await readJsonBody(req);
          const result = decryptData(body.envelope, body.recipientPrivateVault, {
            passphrase: body.passphrase || null,
            verifySenderPublicBundle: body.verifySenderPublicBundle || null,
          });
          sendJson(res, 200, {
            dataBase64: result.plaintext.toString('base64'),
            header: result.header,
            verifiedSigner: result.verifiedSigner,
          });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/sign') {
          const body = await readJsonBody(req);
          if (typeof body.dataBase64 !== 'string') {
            sendJson(res, 400, { error: 'Missing dataBase64 field.' });
            return;
          }
          const data = Buffer.from(body.dataBase64, 'base64');
          const signature = signData(data, body.signerPrivateVault, {
            passphrase: body.passphrase || null,
            filename: body.filename || null,
          });
          sendJson(res, 200, { signature });
          return;
        }

        if (req.method === 'POST' && pathname === '/api/verify') {
          const body = await readJsonBody(req);
          if (typeof body.dataBase64 !== 'string') {
            sendJson(res, 400, { error: 'Missing dataBase64 field.' });
            return;
          }
          const data = Buffer.from(body.dataBase64, 'base64');
          const result = verifyData(data, body.signature, body.signerPublicBundle);
          sendJson(res, 200, result);
          return;
        }

        if (req.method === 'POST' && pathname === '/api/inspect') {
          const body = await readJsonBody(req);
          sendJson(res, 200, inspectObject(body.object));
          return;
        }

        sendJson(res, 404, { error: `Unknown API route: ${pathname}` });
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const status = err.statusCode || 400;
      sendJson(res, status, { error: err.message });
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        port: actualPort,
        host,
        url: `http://${host}:${actualPort}`,
        sessionToken,
        close: () => new Promise((resClose) => server.close(() => resClose())),
      });
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const portArg = Number(process.env.OPEN_PQC_PORT || 4317);
  startServer({ port: portArg, host: '127.0.0.1' })
    .then(({ url }) => {
      process.stdout.write(`open-pqc local Web UI running at ${url}\nPress Ctrl+C to stop.\n`);
    })
    .catch((err) => {
      process.stderr.write(`Failed to start server: ${err.message}\n`);
      process.exitCode = 1;
    });
}
