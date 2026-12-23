// Run: node --test creed/hooks/inject-core.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const offArm = createRequire(import.meta.url)('./ab.js');

function inject(sid, env = {}, file = 'OPERATING_CORE.md') {
  const r = spawnSync('node', [join(HERE, 'inject-core.js'), file], {
    input: JSON.stringify({ session_id: sid }), env: { ...process.env, CREED_AB: '', ...env } });
  return r.stdout.toString();
}

const ids = Array.from({ length: 200 }, (_, i) => `session-${i}`);
process.env.CREED_AB = '1';
const off = ids.filter(offArm);
const on = ids.filter(s => !offArm(s));
delete process.env.CREED_AB;

test('prints the file named in its argument', () => {
  const out = inject(on[0], {}, 'LINE.md');
  assert.match(out, /run the project's own tests/);
  assert.doesNotMatch(out, /# Operating Core/);
});

test('without CREED_AB every session gets the core', () => {
  assert.equal(offArm(off[0]), false);
  assert.match(inject(off[0]), /# Operating Core/);
});

test('with CREED_AB about half the sessions are off, the same way every time', () => {
  assert.ok(off.length > 70 && on.length > 70, `${off.length} off of 200`);
  assert.equal(inject(off[0], { CREED_AB: '1' }), '');
  assert.equal(inject(off[0], { CREED_AB: '1' }), '');
  assert.match(inject(on[0], { CREED_AB: '1' }), /# Operating Core/);
});
