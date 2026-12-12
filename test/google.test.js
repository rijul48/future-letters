import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { makeDB } from './d1shim.js';
import worker from '../src/index.js';

const env = (extra = {}) => ({ DB: makeDB(), ENCRYPTION_KEY: randomBytes(32).toString('base64'), SITE_URL: 'https://x.test', ASSETS: { fetch: async () => new Response('x') }, ...extra });
const get = (e, path, cookie) => worker.fetch(new Request('https://x.test' + path, { headers: cookie ? { cookie } : {} }), e);

test('Google start sends users back to sign-in when Google is not configured', async () => {
  const r = await get(env(), '/api/auth/google/start');
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), '/signin?google=off');
});

test('Google start redirects to Google with a state cookie when configured', async () => {
  const r = await get(env({ GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 'sec' }), '/api/auth/google/start');
  const loc = new URL(r.headers.get('location'));
  assert.equal(loc.origin, 'https://accounts.google.com');
  assert.equal(loc.searchParams.get('redirect_uri'), 'https://x.test/api/auth/google/callback');
  assert.equal(loc.searchParams.get('client_id'), 'cid');
  const cookie = r.headers.get('set-cookie');
  assert.match(cookie, /HttpOnly/);
  assert.ok(cookie.includes(loc.searchParams.get('state')));
});

test('Google callback rejects a missing or mismatched state and never signs in', async () => {
  const e = env({ GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 'sec' });
  globalThis.fetch = async () => { throw new Error('must not call Google without a valid state'); };
  const a = await get(e, '/api/auth/google/callback?code=c&state=s');
  assert.equal(a.headers.get('location'), '/signin?google=failed');
  const b = await get(e, '/api/auth/google/callback?code=c&state=s', 'ltf_gstate=other');
  assert.equal(b.headers.get('location'), '/signin?google=failed');
  assert.ok(![...b.headers.getSetCookie()].some((c) => c.startsWith('ltf_session=') && !c.includes('Max-Age=0')));
});

test('Google callback signs in a verified Google account and marks new users', async () => {
  const e = env({ GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 'sec' });
  const claims = { iss: 'https://accounts.google.com', aud: 'cid', exp: Math.floor(Date.now() / 1000) + 600, email: 'new@example.com', email_verified: true, name: 'New Person' };
  const idToken = 'h.' + Buffer.from(JSON.stringify(claims)).toString('base64url') + '.s';
  globalThis.fetch = async () => new Response(JSON.stringify({ id_token: idToken }), { status: 200 });
  const first = await get(e, '/api/auth/google/callback?code=c&state=st', 'ltf_gstate=st');
  assert.equal(first.headers.get('location'), '/app?welcome=1');
  assert.ok(first.headers.getSetCookie().some((c) => c.startsWith('ltf_session=') && c.includes('HttpOnly')));
  const again = await get(e, '/api/auth/google/callback?code=c&state=st', 'ltf_gstate=st');
  assert.equal(again.headers.get('location'), '/app');
});

test('Google callback refuses a token meant for another app or an unverified email', async () => {
  const e = env({ GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 'sec' });
  const base = { iss: 'https://accounts.google.com', aud: 'cid', exp: Math.floor(Date.now() / 1000) + 600, email: 'a@example.com', email_verified: true, name: 'A' };
  for (const bad of [{ aud: 'someone-else' }, { email_verified: false }]) {
    const tok = 'h.' + Buffer.from(JSON.stringify({ ...base, ...bad })).toString('base64url') + '.s';
    globalThis.fetch = async () => new Response(JSON.stringify({ id_token: tok }), { status: 200 });
    const r = await get(e, '/api/auth/google/callback?code=c&state=st', 'ltf_gstate=st');
    assert.equal(r.headers.get('location'), '/signin?google=failed');
  }
});
