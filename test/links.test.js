// Fails if any page links to something that does not exist, so the site never ships a dead link.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, existsSync } from 'node:fs';

const DIR = new URL('../public/', import.meta.url);
const pages = readdirSync(DIR).filter((f) => f.endsWith('.html'));

function fileFor(path) {
  if (path === '/') return 'index.html';
  const clean = path.replace(/^\//, '').replace(/\/$/, '');
  if (/\.[a-z0-9]+$/i.test(clean)) return clean;
  return clean + '.html';
}
const ids = (html) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));

test('every link and asset on every page exists', () => {
  assert.ok(pages.length >= 5);
  const problems = [];
  for (const page of pages) {
    const html = readFileSync(new URL(page, DIR), 'utf8');
    for (const m of html.matchAll(/(?:href|src)="([^"]*)"/g)) {
      const ref = m[1];
      if (!ref || /^(https?:|mailto:|tel:|data:)/.test(ref) || ref.startsWith('/api/')) continue; // /api/ routes live in the Worker, not in files
      const [pathPart, hash] = ref.split('#');
      const path = (pathPart.split('?')[0]) || '/' + page.replace('index.html', '');
      const file = pathPart ? fileFor(path) : page;
      if (!existsSync(new URL(file, DIR))) { problems.push(`${page}: ${ref} -> missing ${file}`); continue; }
      if (hash && !ids(readFileSync(new URL(file, DIR), 'utf8')).has(hash)) problems.push(`${page}: ${ref} -> no #${hash} on ${file}`);
    }
  }
  assert.deepEqual(problems, []);
});

test('every page has a title, description and one main heading', () => {
  for (const page of pages) {
    const html = readFileSync(new URL(page, DIR), 'utf8');
    assert.match(html, /<title>[^<]{10,70}<\/title>/, page + ' title');
    assert.match(html, /<meta name="description" content="[^"]{30,}/, page + ' description');
    assert.equal((html.match(/<h1[\s>]/g) || []).length, 1, page + ' needs exactly one h1');
  }
});

test('pages use no inline scripts or handlers, so the strict security policy holds', () => {
  for (const page of pages) {
    const html = readFileSync(new URL(page, DIR), 'utf8');
    assert.ok(!/<script(?![^>]*\ssrc=)[^>]*>/.test(html), page + ' has an inline script');
    assert.ok(!/\son[a-z]+="/.test(html), page + ' has an inline handler');
  }
});
