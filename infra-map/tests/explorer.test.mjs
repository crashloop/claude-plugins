// Browser tests for the explorer section: run with `node --test` after `npm install`.
import assert from 'node:assert/strict';
import {readFileSync, rmSync, writeFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright-core';
import {buildPage, demo, explorerOf} from './fixtures.mjs';

const VIEWPORT = {width: 1440, height: 900};
const NOW = new Date('2026-11-26T12:00:00Z');
const EX = 'people';
let browser;

before(async () => {
  const executablePath = process.env.INFRA_MAP_CHROME || '/usr/bin/google-chrome';
  browser = await chromium.launch({executablePath, headless: true});
});
after(async () => {
  await browser?.close();
});

// The browser itself reports a missing map-private.js; no other message is allowed.
const missingFile = m => m.type() === 'error' && /ERR_FILE_NOT_FOUND/.test(m.text()) &&
  /\/map-private\.js$/.test(m.location().url);

/**
 * Opens `url` with the clock fixed at `now`; `errors` collects page and console errors.
 * @param {string} url Page URL.
 * @param {{now?: Date|null, init?: Function, allowMissing?: boolean}} options Clock (null
 *   leaves it real), an init script, and whether a missing map-private.js may be reported.
 */
async function open(url, {now = NOW, init, allowMissing = false} = {}) {
  const ctx = await browser.newContext({viewport: VIEWPORT, locale: 'en-US'});
  const page = await ctx.newPage();
  if (now) await page.clock.setFixedTime(now);
  if (init) await page.addInitScript(init);
  const errors = [];
  page.on('pageerror', e => errors.push('pageerror: ' + e.message));
  page.on('console', m => {
    if (m.type() === 'error' && !(allowMissing && missingFile(m))) {
      errors.push('console: ' + m.text());
    }
  });
  await page.goto(url, {waitUntil: 'load'});
  return {page, errors, ctx};
}

const id = (page, testid) => page.getByTestId(testid);
const rows = page => id(page, `${EX}-row`);
const countLine = page => page.locator(`aside [data-testid="${EX}-count"]`).innerText();
const peopleView = doc => explorerOf(doc).views.find(v => v.id === 'people');

// The rule the page applies, restated for expected values.
function statusOf(cell, now = NOW) {
  if (typeof cell !== 'string' || !cell) return 'none';
  const t = Date.parse(cell);
  if (Number.isNaN(t)) return 'none';
  const d = Math.floor((t - now) / 86400000);
  return d < 0 ? 'expired' : d <= 30 ? 'soon' : 'ok';
}
const matches = (row, q) => row.some(c => String(c).toLowerCase().includes(q));
const sumCounts = line => [...line.matchAll(/: (\d+)/g)].reduce((a, m) => a + +m[1], 0);

test('search, filter and status chips narrow the rows and the match count', async () => {
  const doc = demo(), all = peopleView(doc).rows;
  const {page, errors, ctx} = await open(buildPage(doc) + '#people');
  try {
    const check = async (want, why) => {
      assert.equal(sumCounts(await countLine(page)), want.length, why);
      assert.equal(await rows(page).count(), Math.min(want.length, 200), why);
    };
    await check(all, 'all rows');
    await id(page, `${EX}-search`).fill('TEAM-03');
    let want = all.filter(r => matches(r, 'team-03'));
    assert.ok(want.length > 0 && want.length < all.length);
    await check(want, 'search is case blind');
    await id(page, `${EX}-filter-0`).check();
    want = want.filter(r => r[1] !== '');
    await check(want, 'filter keeps rows with an email');
    await id(page, `${EX}-status-expired`).click();
    assert.equal(await id(page, `${EX}-status-expired`).getAttribute('aria-pressed'), 'true');
    assert.equal(await id(page, `${EX}-status-all`).getAttribute('aria-pressed'), 'false');
    want = want.filter(r => statusOf(r[3]) === 'expired');
    assert.ok(want.length > 0);
    await check(want, 'status chip');
    assert.equal(await id(page, `${EX}-search`).inputValue(), 'TEAM-03', 'search survives');
    await id(page, `${EX}-status-all`).click();
    await id(page, `${EX}-search`).fill('');
    await id(page, `${EX}-filter-0`).uncheck();
    await check(all, 'cleared');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('sorting: click a header sorts ascending, again descending; aria-sort follows', async () => {
  const {page, errors, ctx} = await open(buildPage(demo()) + '#people');
  try {
    const th = id(page, `${EX}-th-name`), first = () => rows(page).first().locator('td').first();
    assert.equal(await th.getAttribute('aria-sort'), 'none');
    await th.click();
    assert.equal(await th.getAttribute('aria-sort'), 'ascending');
    assert.equal(await first().innerText(), 'Person 0000');
    await th.click();
    assert.equal(await th.getAttribute('aria-sort'), 'descending');
    assert.equal(await first().innerText(), 'Person 1499');
    assert.equal(await id(page, `${EX}-th-team`).getAttribute('aria-sort'), 'none');
    await id(page, `${EX}-th-team`).focus();
    await page.keyboard.press('Enter');
    assert.equal(await id(page, `${EX}-th-team`).getAttribute('aria-sort'), 'ascending');
    assert.equal(await th.getAttribute('aria-sort'), 'none');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('grouped view counts match the source rows; clicking a group drills down', async () => {
  const doc = demo(), all = peopleView(doc).rows;
  const {page, errors, ctx} = await open(buildPage(doc) + '#people');
  try {
    await id(page, `${EX}-view-groups`).click();
    assert.equal(await id(page, `${EX}-view-groups`).getAttribute('aria-pressed'), 'true');
    const groups = page.locator(`[data-testid^="${EX}-group-"]`);
    assert.equal(await groups.count(), 12);
    assert.match(await countLine(page), /^12 teams; click one to list its people$/);
    assert.equal(await id(page, `${EX}-th-rows`).getAttribute('aria-sort'), 'descending');
    const cells = await groups.evaluateAll(trs => trs.map(tr =>
      [...tr.cells].map(td => td.textContent)));
    for (const [team, n, mail, expired] of cells) {
      const mine = all.filter(r => r[2] === team);
      assert.equal(+n, mine.length, team);
      assert.equal(+mail, mine.filter(r => r[1] !== '').length, team);
      assert.equal(+expired, mine.filter(r => statusOf(r[3]) === 'expired').length, team);
    }
    // Equal counts fall back to the group key order.
    assert.deepEqual(cells.map(c => c[0]), [...cells.map(c => c[0])].sort());
    await id(page, `${EX}-group-2`).click();
    assert.equal(await id(page, `${EX}-search`).inputValue(), cells[2][0]);
    assert.equal(await id(page, `${EX}-view-people`).getAttribute('aria-pressed'), 'true');
    assert.equal(await countLine(page), `${cells[2][0]}: ${cells[2][1]}`);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('column resize is remembered after a reload; double click on the grip resets it',
  async () => {
    const {page, errors, ctx} = await open(buildPage(demo()) + '#people');
    const th = id(page, `${EX}-th-name`), grip = id(page, `${EX}-grip-name`);
    const width = () => th.evaluate(el => el.offsetWidth);
    try {
      const before = await width(), box = await grip.boundingBox();
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.mouse.move(box.x + box.width / 2 + 80, box.y + box.height / 2, {steps: 4});
      await page.mouse.up();
      const dragged = await width();
      assert.ok(Math.abs(dragged - before - 80) <= 2, `${before} -> ${dragged}`);
      assert.equal(await th.getAttribute('aria-sort'), 'none', 'a drag does not sort');
      await page.reload();
      assert.equal(await width(), dragged);
      const keys = await page.evaluate(() => Object.keys(localStorage));
      assert.ok(keys.includes('infra-map:demo:colw'), String(keys));
      await grip.dblclick();
      assert.equal(await th.evaluate(el => el.style.width), '');
      assert.equal(await th.getAttribute('aria-sort'), 'none');
      await page.reload();
      assert.equal(await th.evaluate(el => el.style.width), '');
      assert.deepEqual(errors, []);
    } finally {
      await ctx.close();
    }
  });

test('tampered column width storage is ignored and drags still work', async () => {
  const url = buildPage(demo()) + '#people';
  const bad = ['5', '"x"', 'true', '[]', '{"people/people": 5}', '{not json',
    '{"people/people": {"name": -5, "team": "wide", "email": 1e999}}'];
  for (const raw of bad) {
    const seed = `localStorage.setItem('infra-map:demo:colw', ${JSON.stringify(raw)})`;
    const {page, errors, ctx} = await open(url, {init: seed});
    try {
      const th = id(page, `${EX}-th-name`), grip = id(page, `${EX}-grip-name`);
      for (const key of ['name', 'team', 'email']) {
        assert.equal(await id(page, `${EX}-th-${key}`).evaluate(el => el.style.width), '', raw);
      }
      const before = await th.evaluate(el => el.offsetWidth), box = await grip.boundingBox();
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.mouse.move(box.x + box.width / 2 + 60, box.y + box.height / 2, {steps: 3});
      await page.mouse.up();
      assert.ok(Math.abs(await th.evaluate(el => el.offsetWidth) - before - 60) <= 2, raw);
      const saved = JSON.parse(await page.evaluate(() =>
        localStorage.getItem('infra-map:demo:colw')));
      assert.equal(typeof saved['people/people'].name, 'number', raw);
      assert.deepEqual(errors, [], raw);
    } finally {
      await ctx.close();
    }
  }
});

test('at most `max` rows are drawn and the count line says so', async () => {
  const doc = demo();
  const {page, errors, ctx} = await open(buildPage(doc) + '#people');
  try {
    assert.equal(await rows(page).count(), 200);
    assert.match(await countLine(page), /^team-\S+: \d+ · .*\d, first 200 shown$/,
      'a countBy line says the cut too');
    await id(page, `${EX}-search`).fill('Person 0007');
    assert.match(await countLine(page), /^team-\S+: 1$/, 'no cut, no note');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
  delete peopleView(doc).countBy;
  const plain = await open(buildPage(doc) + '#people');
  try {
    assert.equal(await rows(plain.page).count(), 200);
    assert.equal(await countLine(plain.page), '1500 matches, first 200 shown');
    await id(plain.page, `${EX}-search`).fill('Person 0007');
    assert.equal(await countLine(plain.page), '1 match');
    assert.deepEqual(plain.errors, []);
  } finally {
    await plain.ctx.close();
  }
});

test('maxNote: false draws `max` rows without the note', async () => {
  for (const countBy of ['team', null]) {
    const doc = demo(), view = peopleView(doc);
    view.maxNote = false;
    if (!countBy) delete view.countBy;
    const {page, errors, ctx} = await open(buildPage(doc) + '#people');
    try {
      assert.equal(await rows(page).count(), 200, String(countBy));
      const line = await countLine(page);
      assert.doesNotMatch(line, /shown/, String(countBy));
      if (!countBy) assert.equal(line, '1500 matches');
      assert.deepEqual(errors, []);
    } finally {
      await ctx.close();
    }
  }
});

test('a hidden column is not drawn or searched but countBy counts it', async () => {
  const doc = demo(), view = peopleView(doc);
  view.columns.push({key: 'kind', label: 'Kind', hidden: true});
  view.rows.forEach((r, i) => r.push(i % 2 ? 'kind-odd' : 'kind-even'));
  view.countBy = 'kind';
  const {page, errors, ctx} = await open(buildPage(doc) + '#people');
  try {
    assert.equal(await id(page, `${EX}-th-kind`).count(), 0);
    assert.equal(await page.locator('aside th[data-sort]').count(), 5);
    assert.equal(await rows(page).first().locator('td').count(), 5);
    assert.doesNotMatch(await rows(page).allInnerTexts().then(t => t.join()), /kind-/);
    assert.equal(await countLine(page), 'kind-even: 750 · kind-odd: 750, first 200 shown');
    await id(page, `${EX}-search`).fill('kind-odd');
    assert.equal(await rows(page).count(), 0, 'hidden cells are not searched');
    await id(page, `${EX}-search`).fill('Person 0003');
    assert.match(await countLine(page), /^kind-odd: 1$/);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

// Every tab renders while the explorer shows its `missing` text.
async function assertMissing(url) {
  const doc = demo();
  const {page, errors, ctx} = await open(url + '#people', {allowMissing: true});
  try {
    const missing = id(page, `${EX}-missing`);
    assert.equal(await missing.innerText(), explorerOf(doc).missing);
    assert.equal(await rows(page).count(), 0);
    for (const tab of doc.tabs) {
      await id(page, 'tab-' + tab.id).click();
      const text = await page.locator('aside').innerText();
      assert.ok(text.trim().length > 0, tab.id);
      assert.doesNotMatch(text, /Unsupported section/, tab.id);
    }
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
}

test('missing private data', async () => {
  const url = buildPage(demo());
  rmSync(fileURLToPath(new URL('map-private.js', url)));
  await assertMissing(url);
});

test('stale private data', async () => {
  const url = buildPage(demo()), file = fileURLToPath(new URL('map-private.js', url));
  const text = readFileSync(file, 'utf8');
  const stale = text.replace(/"build":"[0-9a-f]{12}"/, '"build":"000000000000"');
  assert.notEqual(stale, text);
  writeFileSync(file, stale);
  await assertMissing(url);
});

test('odd rows do not break the explorer', async () => {
  const empty = demo();
  peopleView(empty).rows = [];
  let {page, errors, ctx} = await open(buildPage(empty) + '#people');
  try {
    assert.equal(await rows(page).count(), 0);
    assert.equal(await countLine(page), '');
    await id(page, `${EX}-view-groups`).click();
    assert.equal(await countLine(page), '0 teams; click one to list its people');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
  const odd = demo(), view = peopleView(odd);
  view.rows = view.rows.slice(0, 40);
  assert.ok(view.rows.some(r => r[3] === 'not a date') && view.rows.some(r => r[1] === ''));
  assert.ok(view.rows.some(r => typeof r[4] === 'number') && view.rows.some(r => r[4] === ''));
  ({page, errors, ctx} = await open(buildPage(odd) + '#people'));
  try {
    const bad = rows(page).filter({hasText: 'not a date'}).first();
    assert.equal(await bad.getAttribute('data-status'), 'none');
    for (const [i, col] of view.columns.entries()) {
      for (const dir of ['ascending', 'descending']) {
        await id(page, `${EX}-th-${col.key}`).click();
        assert.equal(await id(page, `${EX}-th-${col.key}`).getAttribute('aria-sort'), dir);
        const cells = await rows(page).evaluateAll((trs, k) =>
          trs.map(tr => tr.cells[k].textContent), i);
        const firstEmpty = cells.indexOf('');
        if (firstEmpty >= 0) {
          assert.ok(cells.slice(firstEmpty).every(c => c === ''), `${col.key} ${dir}`);
        }
      }
    }
    const notes = await rows(page).evaluateAll(trs => trs.map(tr => tr.cells[4].textContent));
    const nums = notes.filter(n => /^\d+$/.test(n)).map(Number);
    assert.deepEqual(nums, [...nums].sort((a, b) => b - a), 'numbers sort as numbers');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('status follows the clock', async () => {
  const doc = demo(), view = peopleView(doc);
  view.rows = [['Soon', '', 't', '2026-12-20', ''], ['Past', '', 't', '2026-11-25', ''],
    ['Later', '', 't', '2027-01-01', '']];
  const url = buildPage(doc) + '#people';
  const statuses = async page => rows(page).evaluateAll(trs => trs.map(tr => tr.dataset.status));
  for (const [now, want] of [[NOW, ['soon', 'expired', 'ok']],
    [new Date('2026-12-21T12:00:00Z'), ['expired', 'expired', 'soon']]]) {
    const {page, errors, ctx} = await open(url, {now});
    try {
      assert.deepEqual(await statuses(page), want, now.toISOString());
      assert.deepEqual(errors, []);
    } finally {
      await ctx.close();
    }
  }
});

// Records when the first row appears and when a key press in search redraws the list.
function timingProbe() {
  const T = window.__timing = {};
  new MutationObserver((records, obs) => {
    if (T.firstRow === undefined && document.querySelector('[data-testid="people-row"]')) {
      T.firstRow = performance.now();
    }
    if (T.key !== undefined && records.some(r => r.target.matches?.('[data-ex-list]'))) {
      T.redraw = performance.now() - T.key;
      obs.disconnect();
    }
  }).observe(document, {childList: true, subtree: true});
  document.addEventListener('keydown', () => { T.key = performance.now() }, true);
}

test('1,500 rows are interactive within one second', async t => {
  const {page, errors, ctx} = await open(buildPage(demo(), ['--embed-private']) + '#people',
    {now: null, init: timingProbe});
  try {
    await rows(page).first().waitFor({state: 'attached'});
    await id(page, `${EX}-search`).focus();
    await page.keyboard.type('5');
    await page.waitForFunction(() => window.__timing.redraw !== undefined);
    const {firstRow, redraw} = await page.evaluate(() => window.__timing);
    t.diagnostic(`first row ${firstRow.toFixed(1)} ms, search redraw ${redraw.toFixed(1)} ms`);
    assert.ok(firstRow < 1000, `first row after ${firstRow} ms`);
    assert.ok(redraw < 1000, `redraw after ${redraw} ms`);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});
