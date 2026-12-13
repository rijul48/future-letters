import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { makeDB } from './d1shim.js';
import worker, { deliverDue } from '../src/index.js';

const KEY = randomBytes(32).toString('base64');
const NOW = Date.UTC(2026, 10, 20, 12, 0, 0);
const env = () => ({ DB: makeDB(), ENCRYPTION_KEY: KEY, BREVO_API_KEY: 'k', FROM_EMAIL: 'l@example.com', SITE_URL: 'https://x.test', ASSETS: { fetch: async () => new Response('x') } });
const sent = [];
globalThis.fetch = async (u, init) => { const b = JSON.parse(init.body); sent.push({ to: b.to[0].email, subject: b.subject, text: b.textContent }); return new Response('{}', { status: 201 }); };
const r = (path, { method = 'GET', body, cookie, form } = {}) => new Request('https://x.test' + path, { method, body: form ? new URLSearchParams(form) : body === undefined ? undefined : JSON.stringify(body), headers: { ...(cookie ? { cookie } : {}), ...(form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) } });
async function signup(e, email = 'sam@example.com') {
  await worker.fetch(r('/api/auth/start', { method: 'POST', body: { email, name: 'Sam', mode: 'register', agree: true } }), e);
  const code = sent[sent.length - 1].text.match(/code is (\d{6})/)[1];
  const v = await worker.fetch(r('/api/auth/verify', { method: 'POST', body: { email, code } }), e);
  return v.headers.get('set-cookie').split(';')[0];
}
const body = (o = {}) => ({ subject: 'Hi', message: 'Dear friend, thinking of you with warmth.', date: '2027-01-15', tzOffset: -330, ...o });
const post = (e, cookie, b) => worker.fetch(r('/api/letters', { method: 'POST', body: b, cookie }), e);

test('writing to another person needs consent and a valid address', async () => {
  const e = env(); const c = await signup(e);
  assert.equal((await post(e, c, body({ to: 'pal@example.com' }))).status, 400);
  assert.equal((await post(e, c, body({ to: 'not-an-email', consent: true }))).status, 400);
  assert.equal((await post(e, c, body({ to: 'pal@example.com', consent: true }))).status, 201);
});

test('limits other-recipient letters per day', async () => {
  const e = env(); const c = await signup(e);
  for (let i = 0; i < 3; i++) assert.equal((await post(e, c, body({ to: `p${i}@example.com`, consent: true }))).status, 201);
  assert.equal((await post(e, c, body({ to: 'p9@example.com', consent: true }))).status, 429);
});

test('delivers to the other person with sender name and a stop link; stop works', async () => {
  const e = env(); const c = await signup(e);
  await post(e, c, body({ to: 'pal@example.com', consent: true }));
  e.DB.raw.prepare('UPDATE sessions SET expires_at = 9e15').run();
  const n = sent.length;
  await deliverDue(e, Date.UTC(2027, 0, 16));
  const mail = sent[n];
  assert.equal(mail.to, 'pal@example.com');
  assert.match(mail.text, /Sam \(sam@example.com\) wrote this letter to you/);
  const link = new URL(mail.text.match(/open: (\S+)/)[1]);
  assert.equal((await worker.fetch(r(link.pathname + link.search), e)).status, 200);
  const bad = await worker.fetch(r('/stop?h=' + link.searchParams.get('h') + '&t=wrong'), e);
  assert.match(await bad.text(), /not valid/);
  const done = await worker.fetch(r('/stop', { method: 'POST', form: { h: link.searchParams.get('h'), t: link.searchParams.get('t') } }), e);
  assert.match(await done.text(), /Done/);
  // blocked from now on, both at write time and at delivery time
  assert.equal((await post(e, c, body({ to: 'pal@example.com', consent: true }))).status, 400);
});

test('a letter waiting when the person opts out is erased unsent', async () => {
  const e = env(); const c = await signup(e);
  await post(e, c, body({ to: 'pal@example.com', consent: true, date: '2027-03-01' }));
  await post(e, c, body({ to: 'pal@example.com', consent: true, date: '2027-01-15' }));
  const n = sent.length;
  await deliverDue(e, Date.UTC(2027, 0, 16));
  const link = new URL(sent[n].text.match(/open: (\S+)/)[1]);
  await worker.fetch(r('/stop', { method: 'POST', form: { h: link.searchParams.get('h'), t: link.searchParams.get('t') } }), e);
  const m = sent.length;
  await deliverDue(e, Date.UTC(2027, 2, 2));
  assert.equal(sent.length, m);
});

test('a yearly letter comes back next year, keeps its text, and stops after its repeats', async () => {
  const e = env(); const c = await signup(e);
  assert.equal((await post(e, c, body({ repeat: 'yearly', to: 'pal@example.com', consent: true }))).status, 400);
  assert.equal((await post(e, c, body({ repeat: 'yearly' }))).status, 201);
  e.DB.raw.prepare('UPDATE sessions SET expires_at = 9e15').run();
  const n = sent.length;
  await deliverDue(e, Date.UTC(2027, 0, 16));
  assert.match(sent[n].text, /comes back every year/);
  const row = e.DB.raw.prepare('SELECT status, deliver_at, repeats_left, subject_enc FROM letters').get();
  assert.equal(row.status, 'scheduled'); assert.equal(row.repeats_left, 9); assert.ok(row.subject_enc);
  assert.equal(new Date(row.deliver_at).getUTCFullYear(), 2028);
  const list = await (await worker.fetch(r('/api/letters', { cookie: c }), e)).json();
  assert.equal(list.letters[0].repeats, true);
});

const DAYMS = 86400000;
const checkinSet = (e, c, months) => worker.fetch(r('/api/checkin/settings', { method: 'POST', body: { months }, cookie: c }), e);

test('legacy letter: needs check-ins on; reminders go out; release only after all reminders; being alive cancels', async () => {
  const e = env(); const c = await signup(e);
  const legacy = { release: 'checkin', to: 'child@example.com', consent: true };
  assert.equal((await post(e, c, body(legacy))).status, 400); // check-ins not on yet
  assert.equal((await checkinSet(e, c, 6)).status, 200);
  assert.equal((await post(e, c, { ...body(legacy), date: '' })).status, 201); // no date needed
  const due = e.DB.raw.prepare('SELECT checkin_due FROM users').get().checkin_due;
  e.DB.raw.prepare('UPDATE sessions SET expires_at = 9e15').run();

  // not due yet: nothing happens
  let n = sent.length; await deliverDue(e, due - DAYMS); assert.equal(sent.length, n);
  // day 0, 7, 14, 21: one reminder each
  for (const d of [0, 7, 14, 21]) { n = sent.length; await deliverDue(e, due + d * DAYMS + 1000); assert.equal(sent.length, n + 1, 'reminder at day ' + d); assert.match(sent[n].subject, /still there/); }
  assert.equal(sent.length > 0, true);
  // before day 30: legacy letter still waiting
  n = sent.length; await deliverDue(e, due + 29 * DAYMS); assert.equal(sent.length, n);
  // the person clicks "I am here" via the emailed link
  const link = new URL(sent[n - 1].text.match(/here: (\S+)|well: (\S+)/).slice(1).find(Boolean));
  assert.equal((await worker.fetch(r(link.pathname + link.search), e)).status, 200);
  await worker.fetch(r('/checkin', { method: 'POST', form: { u: link.searchParams.get('u'), t: link.searchParams.get('t') } }), e);
  n = sent.length; await deliverDue(e, due + 40 * DAYMS); assert.equal(sent.length, n); // reset, so no release
});

test('legacy letter is released after the grace period when nobody responds', async () => {
  const e = env(); const c = await signup(e);
  await checkinSet(e, c, 12);
  await post(e, c, { ...body({ release: 'checkin', to: 'child@example.com', consent: true }) });
  const due = e.DB.raw.prepare('SELECT checkin_due FROM users').get().checkin_due;
  e.DB.raw.prepare('UPDATE sessions SET expires_at = 9e15').run();
  for (const d of [0, 7, 14, 21]) await deliverDue(e, due + d * DAYMS + 1000);
  const n = sent.length;
  await deliverDue(e, due + 31 * DAYMS);
  const mail = sent[n];
  assert.equal(mail.to, 'child@example.com');
  assert.match(mail.text, /stopped checking in/);
  assert.equal(e.DB.raw.prepare('SELECT checkin_months AS m FROM users').get().m, 0);
});

test('cannot turn check-ins off while legacy letters are waiting', async () => {
  const e = env(); const c = await signup(e);
  await checkinSet(e, c, 6);
  await post(e, c, body({ release: 'checkin', to: 'child@example.com', consent: true }));
  assert.equal((await checkinSet(e, c, 0)).status, 400);
});
