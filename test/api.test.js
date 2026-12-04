import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { SignJWT } from 'jose';
import { createApp } from '../app.js';
import { openStore, createUser } from '../store.js';

const key = randomBytes(32);
const password = randomBytes(24).toString('base64url');
const db = openStore(':memory:');
let server, url, token;

async function request(path, { method = 'GET', auth, body } = {}) {
  const res = await fetch(url + path, { method, headers: {
    'Content-Type': 'application/json', ...(auth && { Authorization: 'Bearer ' + auth })
  }, body: body && JSON.stringify(body) });
  return { status: res.status, data: await res.json() };
}

before(async () => {
  for (const name of ['reader', 'writer']) await createUser(db, name, password);
  server = createApp(db, key).listen(0, '127.0.0.1');
  await once(server, 'listening');
  url = 'http://127.0.0.1:' + server.address().port;
  const res = await request('/auth/login', { method: 'POST', body: { login: 'writer', password } });
  assert.equal(res.status, 200);
  token = res.data.access_token;
});
after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
  db.close();
});

test('Login issues a bearer token and rejects incorrect credentials', async () => {
  assert.ok(token);
  const bad = await request('/auth/login', { method: 'POST', body: { login: 'writer', password: 'incorrect' } });
  assert.equal(bad.status, 401);
});
test('Both protected methods require a bearer token', async () => {
  for (const method of ['GET', 'POST']) {
    assert.equal((await request('/api/data', { method })).status, 401);
  }
});
test('Expired tokens and tokens signed by a different key are rejected', async () => {
  for (const [signingKey, ttl] of [[key, '0s'], [randomBytes(32), '15m']]) {
    const auth = await new SignJWT({}).setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setIssuer('secure-notes-api').setAudience('notes-client').setSubject('1')
      .setIssuedAt().setExpirationTime(ttl).sign(signingKey);
    assert.equal((await request('/api/data', { auth })).status, 401);
  }
});
test('Create and list preserve text safely and isolate notes by owner', async () => {
  const text = "Plan <A> & Lisa's notes";
  const created = await request('/api/data', { method: 'POST', auth: token, body: { text } });
  assert.equal(created.status, 201);
  assert.equal(created.data.text, 'Plan &lt;A&gt; &amp; Lisa&#39;s notes');
  assert.deepEqual((await request('/api/data', { auth: token })).data.notes, [created.data]);
  const other = await request('/auth/login', { method: 'POST', body: { login: 'reader', password } });
  assert.deepEqual((await request('/api/data', { auth: other.data.access_token })).data.notes, []);
});
test('Reject an empty note and an oversized note', async () => {
  for (const text of ['   ', 'a'.repeat(1001)]) {
    assert.equal((await request('/api/data', { method: 'POST', auth: token, body: { text } })).status, 400);
  }
});
test('Each account receives an independent password salt', () => {
  const users = db.prepare('SELECT hash, salt FROM users ORDER BY id').all();
  assert.equal(users[0].hash.length, 64);
  assert.notDeepEqual(users[0].salt, users[1].salt);
  assert.notDeepEqual(users[0].hash, users[1].hash);
});
