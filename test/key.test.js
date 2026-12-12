import test from 'node:test';
import assert from 'node:assert/strict';
import { encryptText, decryptText } from '../src/lib.js';

test('any long secret works as ENCRYPTION_KEY and round-trips', async () => {
  const key = 'a long random passphrase with spaces 1234567890!';
  assert.equal(await decryptText(await encryptText('Dear future me', key), key), 'Dear future me');
});

test('a short or missing ENCRYPTION_KEY is refused with a clear message', async () => {
  await assert.rejects(() => encryptText('x', 'short'), /ENCRYPTION_KEY/);
  await assert.rejects(() => encryptText('x', undefined), /ENCRYPTION_KEY/);
});
