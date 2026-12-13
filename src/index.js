import { PLANS, SETTINGS, planFor } from './config.js';
import {
  validateLetter, validateEmail, validateName, encryptText, decryptText, newToken, sha256Hex,
  randomCode, safeEqual, codeEmail, deliveryEmail, sendEmail, recipientHash, stopToken, thirdPartyEmail, nextYearDeliverAt,
} from './lib.js';

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const COOKIE = 'ltf_session';
const ERASE = `status=?, email=NULL, subject_enc=NULL, body_enc=NULL`;

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const fail = (error, status = 400) => json({ ok: false, error }, status);

/* ---------- small helpers ---------- */
async function readJson(request) {
  const raw = await request.text();
  if (raw.length > SETTINGS.maxBodyBytes) return { err: fail('That is too long to send.', 413) };
  try { return { data: JSON.parse(raw) }; } catch { return { err: fail('Please fill in the form.') }; }
}

function sameOrigin(request, env) {
  const origin = request.headers.get('origin');
  if (!origin || !env.SITE_URL) return true; // browsers always send it on form and fetch posts
  try { return origin === new URL(env.SITE_URL).origin; } catch { return true; }
}

async function hit(env, key, windowMs, limit, now) {
  const w = Math.floor(now / windowMs);
  await env.DB.prepare('INSERT INTO rate_limits (k, w, n) VALUES (?, ?, 1) ON CONFLICT (k, w) DO UPDATE SET n = n + 1').bind(key, w).run();
  const r = await env.DB.prepare('SELECT n FROM rate_limits WHERE k = ? AND w = ?').bind(key, w).first();
  return r.n <= limit;
}

const clientIp = (request) => request.headers.get('cf-connecting-ip') || 'unknown';

function sessionCookie(value, request, maxAgeSeconds) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`;
}

function readCookie(request, name) {
  const m = (request.headers.get('cookie') || '').match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? m[1] : null;
}

async function currentUser(request, env, now = Date.now()) {
  const token = readCookie(request, COOKIE);
  if (!token || token.length > 100) return null;
  return env.DB.prepare(
    `SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?`,
  ).bind(await sha256Hex(token), now).first();
}

/* ---------- accounts ---------- */
export async function authStart(request, env, now = Date.now()) {
  const { data, err } = await readJson(request);
  if (err) return err;
  if (data.website) return json({ ok: true }); // a bot filled the hidden field; say nothing
  const email = validateEmail(data.email);
  if (!email) return fail('Please enter a valid email address.');
  const mode = data.mode === 'register' ? 'register' : 'login';
  let name = null;
  if (mode === 'register') {
    name = validateName(data.name);
    if (!name) return fail('Please tell us your name.');
    if (data.agree !== true) return fail('Please confirm you are 18 or older and agree to the Terms and Privacy Notice.');
  }

  const ipOk = await hit(env, 'ip:' + (await sha256Hex(clientIp(request))), HOUR, SETTINGS.authPerIpPerHour, now);
  const emailOk = await hit(env, 'em:' + (await sha256Hex(email)), HOUR, SETTINGS.authPerEmailPerHour, now);
  if (!ipOk || !emailOk) return fail('Too many attempts. Please try again in an hour.', 429);

  const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
  if (mode === 'login' && !existing) return json({ ok: true }); // same answer either way, so addresses cannot be probed

  const code = randomCode();
  await env.DB.prepare('DELETE FROM login_codes WHERE email = ?').bind(email).run();
  await env.DB.prepare('INSERT INTO login_codes (id, email, name, code_hash, expires_at, attempts, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)')
    .bind(crypto.randomUUID(), email, existing ? null : name, await sha256Hex(`${email}:${code}`), now + SETTINGS.codeValidMinutes * MIN, now).run();

  const mail = codeEmail({ code, name: existing ? null : name });
  if (!(await sendEmail(env, { to: email, ...mail }))) {
    await env.DB.prepare('DELETE FROM login_codes WHERE email = ?').bind(email).run();
    return fail('We could not send the email. Please check the address and try again.', 502);
  }
  return json({ ok: true });
}

export async function authVerify(request, env, now = Date.now()) {
  const { data, err } = await readJson(request);
  if (err) return err;
  const email = validateEmail(data.email);
  const code = String(data.code || '').replace(/\s/g, '');
  if (!email || !/^\d{6}$/.test(code)) return fail('Please enter the 6-digit code from your email.');
  if (!(await hit(env, 'vip:' + (await sha256Hex(clientIp(request))), HOUR, SETTINGS.verifyPerIpPerHour, now))) return fail('Too many attempts. Please try again in an hour.', 429);

  const bad = 'That code is not valid or has expired. Please request a new one.';
  const row = await env.DB.prepare('SELECT * FROM login_codes WHERE email = ? ORDER BY created_at DESC LIMIT 1').bind(email).first();
  if (!row || row.expires_at < now || row.attempts >= SETTINGS.codeMaxAttempts) return fail(bad);
  await env.DB.prepare('UPDATE login_codes SET attempts = attempts + 1 WHERE id = ?').bind(row.id).run();
  if (!safeEqual(row.code_hash, await sha256Hex(`${email}:${code}`))) return fail('That code is not right. Please check it and try again.');

  await env.DB.prepare('DELETE FROM login_codes WHERE email = ?').bind(email).run();
  let user = await env.DB.prepare('SELECT id, email, name FROM users WHERE email = ?').bind(email).first();
  let isNew = false;
  if (!user) {
    isNew = true;
    if (!row.name) return fail(bad);
    user = { id: crypto.randomUUID(), email, name: row.name };
    await env.DB.prepare('INSERT INTO users (id, email, name, created_at, last_login_at) VALUES (?, ?, ?, ?, ?)').bind(user.id, email, user.name, now, now).run();
  } else {
    await env.DB.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').bind(now, user.id).run();
  }

  const token = newToken();
  const days = SETTINGS.sessionDays;
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').bind(await sha256Hex(token), user.id, now, now + days * DAY).run();
  return json({ ok: true, isNew, user: { name: user.name, email: user.email } }, 200, { 'set-cookie': sessionCookie(token, request, days * 86400) });
}

export async function authLogout(request, env) {
  const token = readCookie(request, COOKIE);
  if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256Hex(token)).run();
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', request, 0) });
}

async function activeCount(env, userId) {
  const r = await env.DB.prepare(`SELECT COUNT(*) AS c FROM letters WHERE user_id = ? AND status IN ('scheduled','sending')`).bind(userId).first();
  return r.c;
}

export async function me(request, env, now) {
  const user = await currentUser(request, env, now);
  if (!user) return fail('Please sign in.', 401);
  const plan = PLANS[planFor(env, user)];
  return json({ ok: true, user: { name: user.name, email: user.email }, plan: { name: planFor(env, user), maxActiveLetters: plan.maxActiveLetters, maxYearsAhead: plan.maxYearsAhead, maxMessageChars: plan.maxMessageChars, minMessageChars: plan.minMessageChars }, active: await activeCount(env, user.id) });
}

export async function deleteAccount(request, env, now = Date.now()) {
  const user = await currentUser(request, env, now);
  if (!user) return fail('Please sign in.', 401);
  await env.DB.prepare(`UPDATE letters SET ${ERASE} WHERE user_id = ? AND status IN ('scheduled','sending','failed')`).bind('deleted', user.id).run();
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id).run();
  await env.DB.prepare('DELETE FROM login_codes WHERE email = ?').bind(user.email).run();
  await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(user.id).run();
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', request, 0) });
}

/* ---------- letters ---------- */
export async function listLetters(request, env, now) {
  const user = await currentUser(request, env, now);
  if (!user) return fail('Please sign in.', 401);
  const rows = await env.DB.prepare(
    `SELECT id, subject_enc, deliver_at, tz_offset, created_at, status, sent_at, repeats_left FROM letters WHERE user_id = ? AND status != 'deleted' ORDER BY deliver_at`,
  ).bind(user.id).all();
  const letters = [];
  for (const r of rows.results) {
    let subject = null;
    if (r.subject_enc) { try { subject = await decryptText(r.subject_enc, env.ENCRYPTION_KEY); } catch { subject = null; } }
    letters.push({ id: r.id, subject, deliverAt: r.deliver_at, tzOffset: r.tz_offset, createdAt: r.created_at, status: r.status, sentAt: r.sent_at, repeats: r.repeats_left > 0 });
  }
  return json({ ok: true, letters });
}

export async function createLetter(request, env, now = Date.now()) {
  const user = await currentUser(request, env, now);
  if (!user) return fail('Please sign in.', 401);
  const { data, err } = await readJson(request);
  if (err) return err;
  const plan = PLANS[planFor(env, user)];
  const v = validateLetter(data, plan, now);
  if (!v.ok) return fail(v.error);
  const L = v.value;

  if (!(await hit(env, 'let:' + user.id, DAY, SETTINGS.lettersPerUserPerDay, now))) return fail('You have written a lot of letters today. Please come back tomorrow.', 429);
  if ((await activeCount(env, user.id)) >= plan.maxActiveLetters) return fail(`You already have ${plan.maxActiveLetters} letters waiting. You can write more after one is delivered or deleted.`, 429);

  let dest = user.email;
  if (L.to && L.to !== user.email.toLowerCase()) {
    if (!L.consent) return fail('Please confirm that this person knows you and would welcome your letter.');
    if (!(await hit(env, 'rcpt:' + user.id, DAY, SETTINGS.otherRecipientLettersPerUserPerDay, now))) return fail('You can write to other people up to ' + SETTINGS.otherRecipientLettersPerUserPerDay + ' times a day. Please try again tomorrow.', 429);
    const others = await env.DB.prepare(`SELECT COUNT(*) AS c FROM letters WHERE user_id = ? AND status IN ('scheduled','sending') AND email != ?`).bind(user.id, user.email).first();
    if (others.c >= plan.maxActiveOtherLetters) return fail(`You already have ${plan.maxActiveOtherLetters} letters waiting for other people.`, 429);
    const h = await recipientHash(env, L.to);
    if (await env.DB.prepare('SELECT 1 AS x FROM stops WHERE h = ?').bind(h).first()) return fail('This person has asked not to receive letters here. Please choose another address.');
    dest = L.to;
  }
  if (L.repeat && dest !== user.email) return fail('Yearly letters can only be sent to yourself.');
  const id = crypto.randomUUID();
  await env.DB.prepare(`INSERT INTO letters (id, user_id, email, subject_enc, body_enc, deliver_at, tz_offset, created_at, status, repeats_left) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'scheduled', ?)`)
    .bind(id, user.id, dest, await encryptText(L.subject, env.ENCRYPTION_KEY), await encryptText(L.message, env.ENCRYPTION_KEY), L.deliverAt, L.tzOffset, now, L.repeat ? SETTINGS.maxYearlyRepeats : 0).run();
  return json({ ok: true, letter: { id, deliverAt: L.deliverAt, tzOffset: L.tzOffset } }, 201);
}

export async function deleteLetter(request, env, id, now) {
  const user = await currentUser(request, env, now);
  if (!user) return fail('Please sign in.', 401);
  const r = await env.DB.prepare(`UPDATE letters SET ${ERASE} WHERE id = ? AND user_id = ? AND status IN ('scheduled','failed')`).bind('deleted', id, user.id).run();
  if (r.meta.changes) return json({ ok: true });
  const row = await env.DB.prepare('SELECT status FROM letters WHERE id = ? AND user_id = ?').bind(id, user.id).first();
  if (row && row.status === 'sending') return fail('This letter is being delivered right now.', 409);
  return fail('That letter was not found.', 404);
}

/* ---------- scheduled work (runs every hour) ---------- */
export async function deliverDue(env, now = Date.now()) {
  // housekeeping
  await env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now).run();
  await env.DB.prepare('DELETE FROM login_codes WHERE expires_at < ?').bind(now - HOUR).run();
  await env.DB.prepare('DELETE FROM rate_limits WHERE w < ?').bind(Math.floor((now - 2 * DAY) / HOUR)).run();

  const due = await env.DB.prepare(
    `SELECT l.id, l.email, l.subject_enc, l.body_enc, l.tz_offset, l.created_at, l.attempts, l.repeats_left, l.deliver_at, u.name AS from_name, u.email AS from_email FROM letters l LEFT JOIN users u ON u.id = l.user_id
     WHERE (l.status = 'scheduled' OR (l.status = 'sending' AND l.claimed_at < ?)) AND l.deliver_at <= ?
     ORDER BY l.deliver_at LIMIT ?`,
  ).bind(now - SETTINGS.claimTimeoutMs, now, SETTINGS.batchSize).all();

  let sent = 0, failed = 0;
  for (const row of due.results) {
    const claim = await env.DB.prepare(`UPDATE letters SET status = 'sending', claimed_at = ? WHERE id = ? AND (status = 'scheduled' OR (status = 'sending' AND claimed_at < ?))`)
      .bind(now, row.id, now - SETTINGS.claimTimeoutMs).run();
    if (!claim.meta.changes) continue; // another run took it
    let ok = false;
    try {
      const parts = {
        subject: await decryptText(row.subject_enc, env.ENCRYPTION_KEY),
        message: await decryptText(row.body_enc, env.ENCRYPTION_KEY),
        writtenAt: row.created_at,
        tzOffset: row.tz_offset,
        repeatsLeft: row.repeats_left,
      };
      const toOther = row.from_email && row.email && row.email.toLowerCase() !== row.from_email.toLowerCase();
      if (toOther) {
        const h = await recipientHash(env, row.email);
        if (await env.DB.prepare('SELECT 1 AS x FROM stops WHERE h = ?').bind(h).first()) {
          await env.DB.prepare(`UPDATE letters SET ${ERASE} WHERE id = ?`).bind('deleted', row.id).run();
          continue; // the recipient opted out, so the letter is erased unsent
        }
        const stopUrl = `${String(env.SITE_URL || '').replace(/\/$/, '')}/stop?h=${h}&t=${await stopToken(env, h)}`;
        ok = await sendEmail(env, { to: row.email, ...thirdPartyEmail({ ...parts, fromName: row.from_name, fromEmail: row.from_email, stopUrl }) });
      } else {
        ok = await sendEmail(env, { to: row.email, ...deliveryEmail(parts) });
      }
    } catch (e) {
      console.error('delivery error', e.message);
    }
    if (ok && row.repeats_left > 0) {
      // keep the sealed letter and bring it back next year
      await env.DB.prepare(`UPDATE letters SET status = 'scheduled', deliver_at = ?, repeats_left = repeats_left - 1, attempts = 0, claimed_at = NULL, sent_at = ? WHERE id = ?`)
        .bind(nextYearDeliverAt(row.deliver_at, row.tz_offset), now, row.id).run();
      sent++;
    } else if (ok) {
      await env.DB.prepare(`UPDATE letters SET ${ERASE}, sent_at = ? WHERE id = ?`).bind('sent', now, row.id).run();
      sent++;
    } else {
      const attempts = row.attempts + 1;
      await env.DB.prepare('UPDATE letters SET status = ?, attempts = ? WHERE id = ?').bind(attempts >= SETTINGS.maxAttempts ? 'failed' : 'scheduled', attempts, row.id).run();
      failed++;
    }
  }
  return { sent, failed };
}

/* ---------- one-click stop for people who receive letters ---------- */
const stopPage = (body) => new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Stop letters</title><style>body{font-family:system-ui,sans-serif;max-width:460px;margin:12vh auto;padding:0 20px;color:#14213D;line-height:1.5}button{font:inherit;padding:12px 20px;border:0;border-radius:10px;background:#14213D;color:#fff;cursor:pointer}</style></head><body>${body}</body></html>`,
  { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'", 'x-frame-options': 'DENY' } });

export async function stopView(request, env) {
  const u = new URL(request.url);
  const h = u.searchParams.get('h') || '', t = u.searchParams.get('t') || '';
  if (!/^[0-9a-f]{64}$/.test(h) || !safeEqual(t, await stopToken(env, h))) return stopPage('<h1>Link not valid</h1><p>This link is incomplete or has expired.</p>');
  return stopPage(`<h1>Stop letters to this address?</h1><p>You will no longer receive letters that other people write to you on Letters to the Future, and any still waiting will be erased unsent.</p><form method="post" action="/stop"><input type="hidden" name="h" value="${h}"><input type="hidden" name="t" value="${t}"><button type="submit">Yes, stop them</button></form>`);
}
export async function stopDo(request, env, now = Date.now()) {
  let form;
  try { form = await request.formData(); } catch { return stopPage('<h1>Something went wrong</h1><p>Please open the link in your email again.</p>'); }
  const h = String(form.get('h') || ''), t = String(form.get('t') || '');
  if (!/^[0-9a-f]{64}$/.test(h) || !safeEqual(t, await stopToken(env, h))) return stopPage('<h1>Link not valid</h1>');
  await env.DB.prepare('INSERT OR IGNORE INTO stops (h, created_at) VALUES (?, ?)').bind(h, now).run();
  return stopPage('<h1>Done</h1><p>No more letters will be delivered to this address. You can close this page.</p>');
}

/* ---------- routing ---------- */
const PAGE_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

async function servePage(request, env) {
  const res = await env.ASSETS.fetch(request);
  const headers = new Headers(res.headers);
  headers.set('x-content-type-options', 'nosniff');
  headers.set('referrer-policy', 'strict-origin-when-cross-origin');
  headers.set('x-frame-options', 'DENY');
  if ((headers.get('content-type') || '').includes('text/html')) headers.set('content-security-policy', PAGE_CSP);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}


/* ---------- Sign in with Google (optional: needs GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET) ---------- */
const GSTATE = 'ltf_gstate';
const googleRedirectUri = (request) => `${new URL(request.url).origin}/api/auth/google/callback`;
const toSignin = (flag, extra = []) => {
  const h = new Headers({ location: `/signin?${flag}`, 'cache-control': 'no-store' });
  for (const c of extra) h.append('set-cookie', c);
  return new Response(null, { status: 302, headers: h });
};
const gstateCookie = (value, request, maxAge) =>
  `${GSTATE}=${value}; Path=/api/auth/google; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${new URL(request.url).protocol === 'https:' ? '; Secure' : ''}`;

export async function googleStart(request, env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return toSignin('google=off');
  const state = newToken();
  const q = new URLSearchParams({
    client_id: String(env.GOOGLE_CLIENT_ID).trim(), redirect_uri: googleRedirectUri(request), response_type: 'code',
    scope: 'openid email profile', state, prompt: 'select_account',
  });
  return new Response(null, { status: 302, headers: new Headers([
    ['location', `https://accounts.google.com/o/oauth2/v2/auth?${q}`], ['cache-control', 'no-store'],
    ['set-cookie', gstateCookie(state, request, 600)],
  ]) });
}

export async function googleCallback(request, env, now = Date.now()) {
  const url = new URL(request.url);
  const clear = [gstateCookie('', request, 0)];
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return toSignin('google=off', clear);
  if (url.searchParams.get('error')) return toSignin('google=cancelled', clear);
  const state = url.searchParams.get('state');
  const code = url.searchParams.get('code');
  const saved = readCookie(request, GSTATE);
  if (!state || !code || !saved || !safeEqual(state, saved)) return toSignin('google=failed', clear);
  if (!(await hit(env, 'gip:' + (await sha256Hex(clientIp(request))), HOUR, SETTINGS.verifyPerIpPerHour, now))) return toSignin('google=failed', clear);

  const clientId = String(env.GOOGLE_CLIENT_ID).trim();
  let claims;
  try {
    const r = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code, client_id: clientId, client_secret: String(env.GOOGLE_CLIENT_SECRET).trim(), redirect_uri: googleRedirectUri(request), grant_type: 'authorization_code' }),
    });
    if (!r.ok) { console.error(`Google token exchange failed: status ${r.status}`); return toSignin('google=failed', clear); }
    const { id_token } = await r.json();
    // The token comes straight from Google over TLS in exchange for our one-time code, so it is trusted; we still check who it is for.
    claims = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(String(id_token).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))));
  } catch (e) { console.error('Google sign-in error', e.message); return toSignin('google=failed', clear); }
  const issuerOk = claims.iss === 'https://accounts.google.com' || claims.iss === 'accounts.google.com';
  const email = validateEmail(claims.email);
  if (!issuerOk || claims.aud !== clientId || !claims.exp || claims.exp * 1000 < now || claims.email_verified !== true || !email) return toSignin('google=failed', clear);

  let user = await env.DB.prepare('SELECT id, email, name FROM users WHERE email = ?').bind(email).first();
  let isNew = false;
  if (!user) {
    isNew = true;
    user = { id: crypto.randomUUID(), email, name: validateName(claims.name) || validateName(email.split('@')[0]) || 'Friend' };
    await env.DB.prepare('INSERT INTO users (id, email, name, created_at, last_login_at) VALUES (?, ?, ?, ?, ?)').bind(user.id, email, user.name, now, now).run();
  } else {
    await env.DB.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').bind(now, user.id).run();
  }
  const token = newToken();
  const days = SETTINGS.sessionDays;
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').bind(await sha256Hex(token), user.id, now, now + days * DAY).run();
  const h = new Headers({ location: isNew ? '/app?welcome=1' : '/app', 'cache-control': 'no-store' });
  h.append('set-cookie', sessionCookie(token, request, days * 86400));
  h.append('set-cookie', clear[0]);
  return new Response(null, { status: 302, headers: h });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    try {
      if (path.startsWith('/api/')) {
        if (method !== 'GET' && method !== 'HEAD' && !sameOrigin(request, env)) return fail('Request blocked.', 403);
        if (path === '/api/auth/google/start' && method === 'GET') return await googleStart(request, env);
        if (path === '/api/auth/google/callback' && method === 'GET') return await googleCallback(request, env);
        if (path === '/api/me' && method === 'GET') return await me(request, env);
        if (path === '/api/auth/start' && method === 'POST') return await authStart(request, env);
        if (path === '/api/auth/verify' && method === 'POST') return await authVerify(request, env);
        if (path === '/api/auth/logout' && method === 'POST') return await authLogout(request, env);
        if (path === '/api/account/delete' && method === 'POST') return await deleteAccount(request, env);
        if (path === '/api/letters' && method === 'GET') return await listLetters(request, env);
        if (path === '/api/letters' && method === 'POST') return await createLetter(request, env);
        const m = path.match(/^\/api\/letters\/([0-9a-f-]{36})$/);
        if (m && method === 'DELETE') return await deleteLetter(request, env, m[1]);
        return fail('Not found', 404);
      }
      if (path === '/stop' && method === 'GET') return await stopView(request, env);
      if (path === '/stop' && method === 'POST') return await stopDo(request, env);
      return await servePage(request, env);
    } catch (e) {
      console.error('request error', e.message);
      return fail('Something went wrong on our side. Please try again in a moment.', 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(deliverDue(env));
  },
};
