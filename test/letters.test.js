import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { makeDB } from './d1shim.js';
import worker, { deliverDue } from '../src/index.js';
import { PLANS } from '../src/config.js';
import { validateLetter, validateEmail, validateName, computeDeliverAt, encryptText, decryptText, sha256Hex, randomCode } from '../src/lib.js';

const KEY = randomBytes(32).toString('base64');
const NOW = Date.UTC(2026, 10, 20, 12, 0, 0); // 20 Nov 2026
const FREE = PLANS.free;
const L = (o = {}) => ({ subject: 'Hello', message: 'Dear me, I hope you are well and happy.', date: '2027-01-15', tzOffset: -330, ...o });

function makeEnv() {
  return { DB: makeDB(), ENCRYPTION_KEY: KEY, BREVO_API_KEY: 'k', FROM_EMAIL: 'l@example.com', FROM_NAME: 'Letters', SITE_URL: 'https://x.test', ASSETS: { fetch: async () => new Response('<html>asset</html>', { headers: { 'content-type': 'text/html' } }) } };
}
function capture(status = 200) {
  const sent = [];
  globalThis.fetch = async (url, init) => {
    const b = JSON.parse(init.body);
    // normalise the two providers into one shape so tests read the same either way
    sent.push(b.htmlContent !== undefined
      ? { to: b.to.map((x) => x.email), subject: b.subject, html: b.htmlContent, text: b.textContent, _url: url, _headers: init.headers, _raw: b }
      : { ...b, _url: url, _headers: init.headers, _raw: b });
    return new Response('{}', { status: status === 200 ? 201 : status });
  };
  return sent;
}
const req = (path, { method = 'GET', body, cookie, origin, ip } = {}) => new Request('https://x.test' + path, {
  method, body: body === undefined ? undefined : JSON.stringify(body),
  headers: { ...(cookie ? { cookie } : {}), ...(origin ? { origin } : {}), ...(ip ? { 'cf-connecting-ip': ip } : {}) },
});
const call = (env, path, opts) => worker.fetch(req(path, opts), env);
const keepSessions = (env) => env.DB.raw.prepare('UPDATE sessions SET expires_at = 9e15').run(); // tests jump months ahead
const codeFrom = (mail) => mail.text.match(/code is (\d{6})/)[1];

async function register(env, sent, email = 'sam@example.com', name = 'Sambit Mishra') {
  const r = await call(env, '/api/auth/start', { method: 'POST', body: { email, name, mode: 'register', agree: true } });
  assert.equal(r.status, 200);
  const v = await call(env, '/api/auth/verify', { method: 'POST', body: { email, code: codeFrom(sent[sent.length - 1]) } });
  assert.equal(v.status, 200);
  return v.headers.get('set-cookie').split(';')[0];
}

test('delivery time is 9:00 in the writer\'s own time zone', () => {
  assert.equal(new Date(computeDeliverAt('2027-01-15', -330)).toISOString(), '2027-01-15T03:30:00.000Z'); // India
  assert.equal(new Date(computeDeliverAt('2027-01-15', 300)).toISOString(), '2027-01-15T14:00:00.000Z'); // New York
});

test('letter validation', () => {
  assert.equal(validateLetter(L(), FREE, NOW).ok, true);
  assert.equal(validateLetter(L({ message: 'too short' }), FREE, NOW).ok, false);
  assert.equal(validateLetter(L({ date: '2027-02-31' }), FREE, NOW).ok, false);
  assert.equal(validateLetter(L({ date: '2026-11-20' }), FREE, NOW).ok, false, 'today is not allowed');
  assert.equal(validateLetter(L({ date: '2026-11-21' }), FREE, NOW).ok, true, 'tomorrow is allowed');
  assert.equal(validateLetter(L({ date: '2033-01-01' }), FREE, NOW).ok, false, 'beyond 5 years');
  assert.equal(validateLetter(L({ subject: 'x'.repeat(121) }), FREE, NOW).ok, false);
  assert.equal(validateEmail(' Sam@Example.COM '), 'sam@example.com');
  assert.equal(validateEmail('nope'), null);
  assert.equal(validateName('  Sambit   Mishra '), 'Sambit Mishra');
  assert.equal(validateName('<script>'), null);
  assert.match(randomCode(), /^\d{6}$/);
});

test('encryption round-trips, handles Indian scripts, and a wrong key fails', async () => {
  const text = 'ନମସ୍କାର, भविष्य के नाम — hello 🙂';
  const enc = await encryptText(text, KEY);
  assert.ok(!enc.includes('hello'));
  assert.equal(await decryptText(enc, KEY), text);
  await assert.rejects(decryptText(enc, randomBytes(32).toString('base64')));
  assert.equal(await sha256Hex('a'), 'ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb');
});

test('register, sign out, sign in again', async () => {
  const env = makeEnv(); const sent = capture();
  const cookie = await register(env, sent);
  assert.match(cookie, /^ltf_session=/);
  const meRes = await (await call(env, '/api/me', { cookie })).json();
  assert.equal(meRes.user.name, 'Sambit Mishra');
  assert.equal(meRes.user.email, 'sam@example.com');
  assert.equal(meRes.plan.maxActiveLetters, 5);

  await call(env, '/api/auth/logout', { method: 'POST', cookie });
  assert.equal((await call(env, '/api/me', { cookie })).status, 401, 'session is gone after sign out');

  await call(env, '/api/auth/start', { method: 'POST', body: { email: 'SAM@example.com', mode: 'login' } });
  const v = await call(env, '/api/auth/verify', { method: 'POST', body: { email: 'sam@example.com', code: codeFrom(sent.at(-1)) } });
  assert.equal(v.status, 200);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) c FROM users').get().c, 1, 'no duplicate account');
});

test('sign-in safety: unknown email, wrong code, reuse, expiry, limits, bots', async () => {
  const env = makeEnv(); const sent = capture();
  // unknown address on the login tab: same answer, nothing sent
  const u = await call(env, '/api/auth/start', { method: 'POST', body: { email: 'ghost@example.com', mode: 'login' } });
  assert.equal(u.status, 200); assert.equal(sent.length, 0);
  // registration needs a name and the 18+/terms box
  assert.equal((await call(env, '/api/auth/start', { method: 'POST', body: { email: 'a@example.com', mode: 'register', agree: true } })).status, 400);
  assert.equal((await call(env, '/api/auth/start', { method: 'POST', body: { email: 'a@example.com', name: 'A', mode: 'register' } })).status, 400);
  // bots look successful but nothing happens
  assert.equal((await call(env, '/api/auth/start', { method: 'POST', body: { email: 'b@example.com', name: 'B', mode: 'register', agree: true, website: 'x' } })).status, 200);
  assert.equal(sent.length, 0);

  await call(env, '/api/auth/start', { method: 'POST', body: { email: 'c@example.com', name: 'C', mode: 'register', agree: true } });
  const good = codeFrom(sent.at(-1));
  const wrong = good === '000000' ? '000001' : '000000';
  assert.equal((await call(env, '/api/auth/verify', { method: 'POST', body: { email: 'c@example.com', code: wrong } })).status, 400);
  const ok = await call(env, '/api/auth/verify', { method: 'POST', body: { email: 'c@example.com', code: good } });
  assert.equal(ok.status, 200);
  assert.equal((await call(env, '/api/auth/verify', { method: 'POST', body: { email: 'c@example.com', code: good } })).status, 400, 'a code works once');

  // five wrong tries burn the code, even the right one
  await call(env, '/api/auth/start', { method: 'POST', body: { email: 'c@example.com', mode: 'login' } });
  const g2 = codeFrom(sent.at(-1)); const w2 = g2 === '111111' ? '222222' : '111111';
  for (let i = 0; i < 5; i++) await call(env, '/api/auth/verify', { method: 'POST', body: { email: 'c@example.com', code: w2 } });
  assert.equal((await call(env, '/api/auth/verify', { method: 'POST', body: { email: 'c@example.com', code: g2 } })).status, 400);

  // too many code requests for one address
  const env2 = makeEnv(); capture();
  const codes = [];
  for (let i = 0; i < 6; i++) codes.push((await call(env2, '/api/auth/start', { method: 'POST', body: { email: 'd@example.com', name: 'D', mode: 'register', agree: true } })).status);
  assert.deepEqual(codes, [200, 200, 200, 200, 200, 429]);

  // email provider failure leaves nothing behind
  const env3 = makeEnv(); capture(500);
  assert.equal((await call(env3, '/api/auth/start', { method: 'POST', body: { email: 'e@example.com', name: 'E', mode: 'register', agree: true } })).status, 502);
  assert.equal(env3.DB.raw.prepare('SELECT COUNT(*) c FROM login_codes').get().c, 0);

  // expired code
  const env4 = makeEnv(); const s4 = capture();
  await call(env4, '/api/auth/start', { method: 'POST', body: { email: 'f@example.com', name: 'F', mode: 'register', agree: true } });
  env4.DB.raw.prepare('UPDATE login_codes SET expires_at = 1').run();
  assert.equal((await call(env4, '/api/auth/verify', { method: 'POST', body: { email: 'f@example.com', code: codeFrom(s4.at(-1)) } })).status, 400);
});

test('cross-site posts are blocked and the API needs a session', async () => {
  const env = makeEnv(); capture();
  assert.equal((await call(env, '/api/auth/start', { method: 'POST', origin: 'https://evil.test', body: { email: 'a@example.com', mode: 'login' } })).status, 403);
  assert.equal((await call(env, '/api/letters')).status, 401);
  assert.equal((await call(env, '/api/letters', { method: 'POST', body: L() })).status, 401);
  assert.equal((await call(env, '/api/nope')).status, 404);
});

test('full journey: write, list, wait, deliver, erase', async () => {
  const env = makeEnv(); const sent = capture();
  const cookie = await register(env, sent);
  const secret = 'Dear me, remember the mango tree. ଓଡ଼ିଆ';
  const created = await call(env, '/api/letters', { method: 'POST', cookie, body: L({ message: secret }) });
  assert.equal(created.status, 201);
  const { letter } = await created.json();

  const raw = env.DB.raw.prepare('SELECT * FROM letters').get();
  assert.equal(raw.status, 'scheduled');
  assert.equal(raw.email, 'sam@example.com');
  assert.ok(!JSON.stringify(raw).includes('mango') && !JSON.stringify(raw).includes('Hello'), 'nothing is stored in plain form');

  const list = await (await call(env, '/api/letters', { cookie })).json();
  assert.equal(list.letters.length, 1);
  assert.equal(list.letters[0].subject, 'Hello');
  assert.equal(list.letters[0].status, 'scheduled');

  keepSessions(env);
  const before = sent.length;
  assert.deepEqual(await deliverDue(env, NOW), { sent: 0, failed: 0 }, 'nothing is due yet');
  const due = letter.deliverAt + 1000;
  assert.deepEqual(await deliverDue(env, due), { sent: 1, failed: 0 });
  const mail = sent.at(-1);
  assert.equal(sent.length, before + 1);
  assert.deepEqual(mail.to, ['sam@example.com']);
  assert.equal(mail.subject, 'Hello');
  assert.ok(mail.html.includes('mango') && mail.text.includes('ଓଡ଼ିଆ'));

  const after = env.DB.raw.prepare('SELECT * FROM letters').get();
  assert.equal(after.status, 'sent');
  assert.equal(after.email, null); assert.equal(after.body_enc, null); assert.equal(after.subject_enc, null);
  assert.deepEqual(await deliverDue(env, due + 1000), { sent: 0, failed: 0 }, 'never sent twice');
  const l2 = (await (await call(env, '/api/letters', { cookie })).json()).letters[0];
  assert.equal(l2.status, 'sent'); assert.equal(l2.subject, null);
});

test('a failed send is retried, then marked failed after five tries; failed letters can be deleted', async () => {
  const env = makeEnv(); const sent = capture();
  const cookie = await register(env, sent);
  const { letter } = await (await call(env, '/api/letters', { method: 'POST', cookie, body: L() })).json();
  keepSessions(env);
  globalThis.fetch = async () => new Response('no', { status: 500 });
  for (let i = 1; i <= 5; i++) assert.deepEqual(await deliverDue(env, letter.deliverAt + i * 1000), { sent: 0, failed: 1 });
  const row = env.DB.raw.prepare('SELECT status, attempts FROM letters').get();
  assert.equal(row.status, 'failed'); assert.equal(row.attempts, 5);
  assert.equal((await call(env, '/api/letters/' + letter.id, { method: 'DELETE', cookie })).status, 200);
});

test('delete a waiting letter; nobody else can touch it', async () => {
  const env = makeEnv(); const sent = capture();
  const cookie = await register(env, sent);
  const { letter } = await (await call(env, '/api/letters', { method: 'POST', cookie, body: L() })).json();
  const other = await register(env, sent, 'other@example.com', 'Other');
  assert.equal((await call(env, '/api/letters/' + letter.id, { method: 'DELETE', cookie: other })).status, 404, 'not theirs');
  assert.equal((await call(env, '/api/letters/' + letter.id, { method: 'DELETE', cookie })).status, 200);
  const row = env.DB.raw.prepare('SELECT * FROM letters').get();
  assert.equal(row.status, 'deleted'); assert.equal(row.email, null); assert.equal(row.body_enc, null);
  assert.equal((await (await call(env, '/api/letters', { cookie })).json()).letters.length, 0);
  assert.equal((await (await call(env, '/api/letters', { cookie: other })).json()).letters.length, 0);
});

test('free plan allows five waiting letters', async () => {
  const env = makeEnv(); const sent = capture();
  const cookie = await register(env, sent);
  for (let i = 0; i < 5; i++) assert.equal((await call(env, '/api/letters', { method: 'POST', cookie, body: L() })).status, 201);
  assert.equal((await call(env, '/api/letters', { method: 'POST', cookie, body: L() })).status, 429);
  const me = await (await call(env, '/api/me', { cookie })).json();
  assert.equal(me.active, 5);
});

test('deleting the account erases letters, sessions and the user', async () => {
  const env = makeEnv(); const sent = capture();
  const cookie = await register(env, sent);
  await call(env, '/api/letters', { method: 'POST', cookie, body: L() });
  assert.equal((await call(env, '/api/account/delete', { method: 'POST', cookie })).status, 200);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) c FROM users').get().c, 0);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) c FROM sessions').get().c, 0);
  const row = env.DB.raw.prepare('SELECT * FROM letters').get();
  assert.equal(row.status, 'deleted'); assert.equal(row.body_enc, null); assert.equal(row.email, null);
  assert.equal((await call(env, '/api/me', { cookie })).status, 401);
});

test('pages are served with security headers; housekeeping removes old rows', async () => {
  const env = makeEnv(); capture();
  const res = await call(env, '/');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  env.DB.raw.prepare("INSERT INTO sessions VALUES ('h', 'u', 1, 2)").run();
  await deliverDue(env, NOW);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) c FROM sessions').get().c, 0);
});

test('email goes through Brevo by default, and Resend when chosen', async () => {
  const env = makeEnv(); const sent = capture();
  await call(env, '/api/auth/start', { method: 'POST', body: { email: 'a@example.com', name: 'A', mode: 'register', agree: true } });
  assert.equal(sent[0]._url, 'https://api.brevo.com/v3/smtp/email');
  assert.equal(sent[0]._headers['api-key'], 'k');
  assert.deepEqual(sent[0]._raw.sender, { name: 'Letters', email: 'l@example.com' });
  assert.deepEqual(sent[0]._raw.to, [{ email: 'a@example.com' }]);

  const env2 = makeEnv(); env2.EMAIL_PROVIDER = 'resend'; env2.RESEND_API_KEY = 'r';
  const sent2 = capture();
  await call(env2, '/api/auth/start', { method: 'POST', body: { email: 'b@example.com', name: 'B', mode: 'register', agree: true } });
  assert.equal(sent2[0]._url, 'https://api.resend.com/emails');
  assert.equal(sent2[0].from, 'Letters <l@example.com>');
});
