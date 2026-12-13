import { SETTINGS } from './config.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DAY = 24 * 60 * 60 * 1000;

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export const CHECKIN_FAR = 253402300799000; // sentinel: a legacy letter has no date until it is released

/* ---------- dates ---------- */
// tzOffset is what the browser reports: minutes UTC is ahead of local time (India: -330).
export function computeDeliverAt(dateStr, tzOffset) {
  const [y, m, d] = dateStr.split('-').map(Number);
  return Date.UTC(y, m - 1, d, SETTINGS.deliveryHourLocal, 0, 0) + tzOffset * 60000;
}
function isRealDate(dateStr) {
  const [y, m, d] = dateStr.split('-').map(Number);
  const t = new Date(Date.UTC(y, m - 1, d));
  return t.getUTCFullYear() === y && t.getUTCMonth() === m - 1 && t.getUTCDate() === d;
}
export function localDateString(ms, tzOffset) {
  return new Date(ms - tzOffset * 60000).toISOString().slice(0, 10);
}
// Same day next year in the writer's own time zone (29 Feb falls back to 28 Feb).
export function nextYearDeliverAt(deliverAt, tzOffset) {
  const [y, m, d] = localDateString(deliverAt, tzOffset).split('-').map(Number);
  const last = new Date(Date.UTC(y + 1, m, 0)).getUTCDate();
  return computeDeliverAt(`${y + 1}-${String(m).padStart(2, '0')}-${String(Math.min(d, last)).padStart(2, '0')}`, tzOffset);
}
export function prettyDate(ms, tzOffset) {
  return new Date(ms - tzOffset * 60000).toLocaleDateString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'long', year: 'numeric' });
}

/* ---------- validation ---------- */
export function validateEmail(raw) {
  const email = String(raw || '').trim().toLowerCase();
  return email.length <= 254 && EMAIL_RE.test(email) ? email : null;
}
export function validateName(raw) {
  const name = String(raw || '').replace(/\s+/g, ' ').trim();
  return name.length >= 1 && name.length <= SETTINGS.maxNameChars && !/[\u0000-\u001f<>]/.test(name) ? name : null;
}

export function validateLetter(input, plan, now = Date.now()) {
  if (!input || typeof input !== 'object') return { ok: false, error: 'Please fill in the form.' };

  const message = String(input.message || '').trim();
  if (message.length < plan.minMessageChars) return { ok: false, error: `Your letter needs at least ${plan.minMessageChars} characters.` };
  if (message.length > plan.maxMessageChars) return { ok: false, error: `Your letter can be up to ${plan.maxMessageChars} characters.` };

  let subject = String(input.subject || '').trim();
  if (subject.length > plan.maxSubjectChars) return { ok: false, error: `Please keep the subject under ${plan.maxSubjectChars} characters.` };
  if (!subject) subject = 'A letter from your past self';

  const date = String(input.date || '');
  if (input.release !== 'checkin' && (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !isRealDate(date))) return { ok: false, error: 'Please choose a delivery date.' };

  const tzOffset = Number(input.tzOffset);
  if (!Number.isInteger(tzOffset) || Math.abs(tzOffset) > 840) return { ok: false, error: 'We could not read your time zone. Please reload the page.' };

  if (input.release === 'checkin') {
    let to2 = null;
    const rawTo2 = String(input.to || '').trim();
    if (rawTo2) to2 = validateEmail(rawTo2);
    if (!to2) return { ok: false, error: 'A legacy letter needs the email address of the person who should receive it.' };
    return { ok: true, value: { subject, message, deliverAt: CHECKIN_FAR, tzOffset, to: to2, consent: input.consent === true, repeat: false, checkin: true } };
  }

  if (date <= localDateString(now, tzOffset)) return { ok: false, error: 'Please choose a date from tomorrow onwards.' };
  const deliverAt = computeDeliverAt(date, tzOffset);
  if (deliverAt > now + plan.maxYearsAhead * 366 * DAY) return { ok: false, error: `Letters can be scheduled up to ${plan.maxYearsAhead} years ahead.` };

  let to = null;
  const rawTo = String(input.to || '').trim();
  if (rawTo) { to = validateEmail(rawTo); if (!to) return { ok: false, error: 'Please check the recipient email address.' }; }

  return { ok: true, value: { subject, message, deliverAt, tzOffset, to, consent: input.consent === true, repeat: input.repeat === 'yearly' } };
}

/* ---------- crypto ---------- */
function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function fromB64(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
async function aesKey(secret) {
  const text = String(secret || '').trim();
  if (text.length < 24) throw new Error('ENCRYPTION_KEY is missing or too short (use at least 24 random characters)');
  let raw;
  try { raw = fromB64(text); } catch { raw = null; }
  // A key that is already 32 bytes of base64 is used as is; any other long secret is stretched to 32 bytes with SHA-256.
  if (!raw || raw.length !== 32) raw = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
export async function encryptText(text, keyB64) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(keyB64), new TextEncoder().encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return toB64(out);
}
export async function decryptText(b64, keyB64) {
  const raw = fromB64(b64);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, await aesKey(keyB64), raw.slice(12));
  return new TextDecoder().decode(pt);
}
export function newToken() {
  return toB64(crypto.getRandomValues(new Uint8Array(24))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export async function sha256Hex(s) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
  return [...d].map((x) => x.toString(16).padStart(2, '0')).join('');
}

export function randomCode() {
  const a = new Uint32Array(1);
  const limit = 4294967296 - (4294967296 % 1000000); // avoids bias
  let x;
  do { crypto.getRandomValues(a); x = a[0]; } while (x >= limit);
  return String(x % 1000000).padStart(6, '0');
}
export function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

/* ---------- email ---------- */
const shell = (inner) => `<!doctype html><html><body style="margin:0;padding:24px;background:#EEF3F8;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;color:#14233A">
<div style="max-width:560px;margin:0 auto;border-radius:6px;padding:6px;background:repeating-linear-gradient(135deg,#D9442F 0 14px,#fff 14px 28px,#2F5DA8 28px 42px,#fff 42px 56px)">
<div style="background:#FBFCFE;border-radius:3px;padding:28px 26px;line-height:1.6;font-size:16px">${inner}
<p style="margin:28px 0 0;font-size:13px;color:#4B5B73">${escapeHtml(SETTINGS.brand)} &middot; ${escapeHtml(SETTINGS.family)}</p>
</div></div></body></html>`;

export function codeEmail({ code, name }) {
  const hi = name ? `Hello ${escapeHtml(name)},` : 'Hello,';
  return {
    subject: `${code} is your Letters to the Future code`,
    html: shell(`<p style="margin:0 0 10px">${hi}</p>
<p style="margin:0 0 14px">Use this code to sign in. It works for ${SETTINGS.codeValidMinutes} minutes.</p>
<p style="margin:0 0 18px;font-size:34px;letter-spacing:.3em;font-weight:700;font-family:ui-monospace,Menlo,Consolas,monospace">${escapeHtml(code)}</p>
<p style="font-size:14px;color:#4B5B73;margin:0">If you did not ask for this, you can ignore this email. Nobody can sign in without the code.</p>`),
    text: `Your Letters to the Future code is ${code}. It works for ${SETTINGS.codeValidMinutes} minutes.\n\nIf you did not ask for this, you can ignore this email.`,
  };
}

export function deliveryEmail({ subject, message, writtenAt, tzOffset, repeatsLeft = 0 }) {
  const written = prettyDate(writtenAt, tzOffset);
  const tail = repeatsLeft > 0
    ? `This letter comes back every year on this date, ${repeatsLeft} more time${repeatsLeft === 1 ? '' : 's'}. You can stop it any time from your account.`
    : 'This letter has now been erased from our system, so keep this email if you want to read it again.';
  return {
    subject,
    html: shell(`<p style="margin:0 0 18px;font-size:14px;color:#4B5B73">You wrote this on ${escapeHtml(written)}.</p>
<div style="white-space:pre-wrap;word-wrap:break-word">${escapeHtml(message)}</div>
<p style="margin:28px 0 0;font-size:14px;color:#4B5B73">${escapeHtml(tail)}</p>`),
    text: `You wrote this on ${written}.\n\n${message}\n\n${tail}`,
  };
}

// Email provider is chosen by EMAIL_PROVIDER ("brevo" by default, or "resend").
// To add another provider, add a branch here. Nothing else in the app needs to change.
export async function sendEmail(env, { to, subject, html, text }) {
  if (env.DRY_RUN === 'true') {
    console.log('DRY_RUN: would send an email'); // never log addresses or letter text
    return true;
  }
  const name = env.FROM_NAME || SETTINGS.brand;
  const provider = String(env.EMAIL_PROVIDER || 'brevo').toLowerCase();
  if (provider === 'resend') {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: `${name} <${env.FROM_EMAIL}>`, to: [to], subject, html, text }),
    });
    return r.ok;
  }
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': String(env.BREVO_API_KEY || '').trim().replace(/^["']|["']$/g, ''), 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ sender: { name, email: env.FROM_EMAIL }, to: [{ email: to }], subject, htmlContent: html, textContent: text }),
  });
  if (r.ok) return true;
  // Log only Brevo's status and error code/message so a failure can be diagnosed in Cloudflare logs.
  // Never log the recipient address, the letter text or any key.
  let detail = '';
  try { const b = await r.json(); detail = `${b.code || ''} ${b.message || ''}`.trim().slice(0, 200); } catch {}
  console.error(`Brevo send failed: status ${r.status} ${detail}`);
  return false;
}

/* ---------- letters to other people: opt-out ---------- */
export async function recipientHash(env, email) {
  return sha256Hex(`rcpt:${String(env.ENCRYPTION_KEY || '').trim()}:${String(email).trim().toLowerCase()}`);
}
export async function stopToken(env, h) {
  return (await sha256Hex(`stop:${String(env.ENCRYPTION_KEY || '').trim()}:${h}`)).slice(0, 32);
}
export function thirdPartyEmail({ subject, message, writtenAt, tzOffset, fromName, fromEmail, stopUrl, legacy = false }) {
  const written = prettyDate(writtenAt, tzOffset);
  const who = `${fromName || 'Someone'} (${fromEmail})`;
  return {
    subject,
    html: shell(`<p style="margin:0 0 6px;font-size:14px;color:#4B5B73">${escapeHtml(who)} wrote this letter to you on ${escapeHtml(written)}${legacy ? ' and asked us to deliver it only if they stopped checking in with us, and they did not respond to our reminders. If you know them, please reach out to them gently.' : ' and asked us to deliver it today.'}</p>
<div style="white-space:pre-wrap;word-wrap:break-word;margin-top:16px">${escapeHtml(message)}</div>
<p style="margin:28px 0 0;font-size:13px;color:#4B5B73">This letter has been erased from our system. Do not want letters like this? <a href="${escapeHtml(stopUrl)}">Stop all letters to this address</a> (one click, no account needed).</p>`),
    text: `${who} wrote this letter to you on ${written}${legacy ? ' and asked us to deliver it only if they stopped checking in with us, and they did not respond to our reminders. If you know them, please reach out to them gently.' : ' and asked us to deliver it today.'}\n\n${message}\n\nThis letter has been erased from our system. To stop all letters to this address, open: ${stopUrl}`,
  };
}

/* ---------- check-in (legacy letters) ---------- */
export async function checkinToken(env, userId) {
  return (await sha256Hex(`checkin:${String(env.ENCRYPTION_KEY || '').trim()}:${userId}`)).slice(0, 32);
}
export function checkinEmail({ name, daysLeft, url, waiting }) {
  const hi = name ? `Hello ${escapeHtml(name)},` : 'Hello,';
  return {
    subject: 'Are you still there? A quick check-in from Letters to the Future',
    html: shell(`<p style="margin:0 0 10px">${hi}</p>
<p style="margin:0 0 14px">You asked us to check in with you. Please confirm you are well with one click.</p>
<p style="margin:0 0 18px"><a href="${escapeHtml(url)}" style="display:inline-block;background:#14213D;color:#fff;padding:12px 20px;border-radius:10px;text-decoration:none">I am here</a></p>
<p style="font-size:14px;color:#4B5B73;margin:0">You have ${waiting} legacy letter${waiting === 1 ? '' : 's'} waiting. If we do not hear from you in ${daysLeft} day${daysLeft === 1 ? '' : 's'}, they will be delivered to the people you chose. Signing in also counts as checking in. You can turn check-ins off from your account.</p>`),
    text: `Hello${name ? ' ' + name : ''},\n\nYou asked us to check in with you. Please confirm you are well: ${url}\n\nYou have ${waiting} legacy letter${waiting === 1 ? '' : 's'} waiting. If we do not hear from you in ${daysLeft} day${daysLeft === 1 ? '' : 's'}, they will be delivered to the people you chose. Signing in also counts as checking in. You can turn check-ins off from your account.`,
  };
}
