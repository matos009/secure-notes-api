import express from 'express';
import { SignJWT, jwtVerify } from 'jose';
import { authenticate } from './store.js';

const issuer = 'secure-notes-api';
const audience = 'notes-client';

function presentNote(row) {
  const text = row.text.replaceAll('&', '&amp;').replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
  return { id: row.id, text };
}

export function createApp(db, key) {
  if (!(key instanceof Uint8Array) || key.byteLength < 32) throw new Error('JWT key too short');
  const app = express();
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
    next();
  });
  app.use(express.json({ limit: '16kb' }));

  app.post('/auth/login', async (req, res) => {
    const { login, password } = req.body ?? {};
    if (typeof login !== 'string' || !login.length || login.length > 64 ||
        typeof password !== 'string' || !password.length || password.length > 256) {
      return res.status(400).json({ error: 'invalid_credentials_format' });
    }
    const id = await authenticate(db, login, password);
    if (!id) return res.status(401).json({ error: 'invalid_credentials' });
    const token = await new SignJWT({}).setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setSubject(id).setIssuer(issuer).setAudience(audience).setIssuedAt()
      .setExpirationTime('15m').sign(key);
    res.json({ access_token: token, token_type: 'Bearer', expires_in: 900 });
  });

  app.use('/api', async (req, res, next) => {
    const [scheme, token, extra] = (req.get('Authorization') ?? '').split(' ');
    if (scheme?.toLowerCase() === 'bearer' && token && extra === undefined) {
      try {
        const { payload } = await jwtVerify(token, key, {
          algorithms: ['HS256'], issuer, audience, typ: 'JWT', requiredClaims: ['exp', 'iat', 'sub']
        });
        if (typeof payload.sub === 'string' && /^[1-9][0-9]*$/.test(payload.sub)) {
          res.locals.owner = payload.sub;
          return next();
        }
      } catch { /* Invalid or expired credential. */ }
    }
    res.set('WWW-Authenticate', 'Bearer').status(401).json({ error: 'unauthorized' });
  });

  app.get('/api/data', (_req, res) => {
    const rows = db.prepare('SELECT id, text FROM notes WHERE owner = ? ORDER BY id').all(res.locals.owner);
    res.json({ notes: rows.map(presentNote) });
  });

  app.post('/api/data', (req, res) => {
    const text = req.body?.text;
    if (typeof text !== 'string' || !text.trim() || text.length > 1000) {
      return res.status(400).json({ error: 'invalid_note' });
    }
    const result = db.prepare('INSERT INTO notes(owner, text) VALUES (?, ?)').run(res.locals.owner, text);
    res.status(201).json(presentNote({ id: Number(result.lastInsertRowid), text }));
  });

  app.use((_req, res) => res.status(404).json({ error: 'not_found' }));
  app.use((error, _req, res, _next) => {
    const status = [400, 413, 415].includes(error.status) ? error.status : 500;
    res.status(status).json({ error: status === 500 ? 'server_error' : 'invalid_request' });
  });
  return app;
}
