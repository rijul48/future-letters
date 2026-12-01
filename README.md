# Letters to the Future

Write a letter today. It is emailed to you on the date you choose.
One Cloudflare Worker serves the page (`public/`) and the API (`src/`), with D1 for storage and Brevo for email (Resend also works).

## How it works
- **Pages** (`public/`): home, sign in or register, dashboard, privacy, terms and a 404 page. No framework and no build step.
- **Accounts:** no passwords. A person enters their email and gets a 6-digit code (valid 10 minutes, 5 tries). A first code creates the account. Sessions are an HttpOnly cookie, stored hashed, valid 30 days.
- **Letters:** subject and body are encrypted (AES-GCM) before they reach the database. A letter is scheduled straight away because the account email is already verified.
- **Delivery:** an hourly cron (`scheduled()`) emails due letters around 9:00 in the writer's own time zone, retries up to 5 times, then erases the address, subject and body. Deleting a letter or the account erases the same way.
- **Safety:** rate limits on codes and letters, a hidden honeypot field, same-site checks on every write, and a strict content security policy on pages.

## Run the tests (no account needed)
```
npm test
```
Needs Node 22 or newer. The tests cover sign-in and its safety limits, encryption, the write-deliver-erase journey, retries, deletion, and a check that no page has a dead link.

## Deploy, step by step
1. `npm install`
2. `npx wrangler login` (opens your browser to sign in to Cloudflare).
3. `npx wrangler d1 create future-letters` and copy the `database_id` it prints into `wrangler.toml`.
4. `npx wrangler d1 execute future-letters --remote --file=schema.sql`
5. Make an encryption key and store it. Keep a safe copy: **letters cannot be read without it**.
   - `npm run genkey` prints a key.
   - `npx wrangler secret put ENCRYPTION_KEY` and paste it.
6. In Brevo, add and verify your sender address (or domain), create an API key, then `npx wrangler secret put BREVO_API_KEY`. To use Resend instead, set `EMAIL_PROVIDER = "resend"` and store `RESEND_API_KEY`.
7. Edit `FROM_EMAIL` and `SITE_URL` in `wrangler.toml` (use your verified sender address).
8. `npx wrangler deploy`
9. In the Cloudflare dashboard, open the Worker, then Settings, Domains and Routes, and attach your address (for example `letters.yourdomain.com`).

Try it end to end with your own email before sharing the link. For local testing, copy `.dev.vars.example` to `.dev.vars` and run `npm run dev` (with `DRY_RUN=true` no email is sent).

## Where to extend
- `src/config.js`: every limit and plan. Add a `plus` plan and teach `planFor()` who has it.
- `src/lib.js`: validation, crypto and email templates.
- `src/index.js`: routes, accounts and the hourly delivery job.
- `public/`: the pages. Edit the HTML directly.
- Ideas ready to plug in: paid plan via Razorpay, letters on a repeating date, photo attachments (R2 storage), more languages for the page and emails, a Cloudflare Turnstile check on the form.

## Before a public launch
- Have the terms and privacy text reviewed (the plain-language terms on the page are a draft).
- Check your Brevo plan limits, and set `MAX_NEW_PER_DAY` to match.
- Keep a backup of `ENCRYPTION_KEY` somewhere safe and separate from the code.
- Add your business name, contact address and grievance contact to `public/privacy.html` and `public/terms.html`, and have them checked by a lawyer.
- After you pick a final web address, add a `Sitemap:` line to `public/robots.txt`.
