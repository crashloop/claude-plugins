// Browser tests for the page template: run with `node --test` after `npm install`.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {chromium} from 'playwright-core';
import {HOSTILE, LONG_TITLE, buildPage, demo, hostile, protoIds, sparse, wide}
  from './fixtures.mjs';

const VIEWPORT = {width: 1440, height: 900};
let browser;

before(async () => {
  const executablePath = process.env.INFRA_MAP_CHROME || '/usr/bin/google-chrome';
  browser = await chromium.launch({executablePath, headless: true});
});
after(async () => {
  await browser?.close();
});

// Opens `url` in a fresh context; `errors` collects page errors, console errors and dialogs.
async function open(url, context) {
  const ctx = context || await browser.newContext({viewport: VIEWPORT});
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push('pageerror: ' + e.message));
  page.on('console', m => m.type() === 'error' && errors.push('console: ' + m.text()));
  page.on('dialog', d => {
    errors.push('dialog: ' + d.message());
    d.dismiss();
  });
  await page.goto(url, {waitUntil: 'load'});
  return {page, errors, ctx};
}

const id = (page, testid) => page.getByTestId(testid);
const pressed = async (page, testid) => (await id(page, testid).getAttribute('aria-pressed'));

test('demo renders every tab without console errors', async () => {
  const doc = demo();
  const {page, errors, ctx} = await open(buildPage(doc));
  try {
    assert.equal(await page.locator('nav [data-tab]').count(), doc.tabs.length);
    assert.equal(await page.locator('svg#map [data-testid^="node-"]').count(),
      doc.map.nodes.filter(n => n.kind !== 'region').length);
    for (const tab of doc.tabs) {
      await id(page, 'tab-' + tab.id).click();
      assert.equal(await pressed(page, 'tab-' + tab.id), 'true');
      const text = await page.locator('aside').innerText();
      assert.ok(text.trim().length > 0, tab.id);
      assert.doesNotMatch(text, /Unsupported section/, tab.id);
    }
    assert.ok(await page.getByTestId('people-row').count() > 0, 'explorer rows load');
    await id(page, 'tab-map').click();
    assert.equal(await page.locator('aside h2').first().innerText(), 'Overview');
    assert.equal(await page.locator('aside b').first().innerText(), 'synthetic');
    await id(page, 'tab-flows').click();
    assert.equal(await page.locator('.flowbtn').count(), doc.map.flows.length);
    assert.equal(await pressed(page, 'flow-login'), 'true');
    await id(page, 'tab-risks').click();
    await id(page, 'chip-sev-Critical').click();
    assert.equal(await page.locator('.finding').count(), 1);
    await id(page, 'chip-prio-P0').click();
    assert.match(await page.locator('aside').innerText(), /No findings match\./);
    await id(page, 'node-web').click();
    assert.equal(await page.locator('aside .card h2').first().innerText(), 'Web portal');
    assert.equal(await page.locator('aside .card table td').first().innerText(), '443');
    await id(page, 'card-link').click();
    assert.equal(await pressed(page, 'tab-risks'), 'true');
    assert.equal(await pressed(page, 'tab-map'), 'false');
    assert.equal(await page.evaluate(() => location.hash), '#risks');
    assert.equal(await page.locator('aside .card h2').count(), 0, 'the card closes');
    await id(page, 'node-web').click();
    await id(page, 'card-close').click();
    assert.equal(await page.locator('aside .card h2').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('hostile text shows as text', async () => {
  const {page, errors, ctx} = await open(buildPage(hostile()));
  try {
    await id(page, 'node-web').click();
    const text = await page.locator('aside').innerText();
    assert.equal(text.split(HOSTILE).length - 1, 2, 'the fact and the finding title');
    assert.equal(await page.locator('aside img').count(), 0);
    await id(page, 'tab-risks').click();
    assert.ok((await page.locator('aside').innerText()).includes(HOSTILE));
    assert.equal(await page.locator('img').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('sparse map renders without errors', async () => {
  const {page, errors, ctx} = await open(buildPage(sparse()));
  try {
    assert.equal(await id(page, 'tour').isVisible(), false);
    await id(page, 'node-web').click();
    assert.equal(await page.locator('aside .card h2').innerText(), 'Web portal');
    assert.equal(await page.locator('aside .card li').count(), 0);
    await id(page, 'tab-flows').click();
    assert.equal(await page.locator('.flowbtn').count(), 0);
    assert.equal(await page.locator('ol.steps').count(), 0);
    await id(page, 'tab-risks').click();
    assert.equal(await page.locator('.chip').count(), 0);
    assert.equal(await page.locator('.finding').count(), 0);
    assert.doesNotMatch(await page.locator('aside').innerText(), /No findings match/);
    await page.goto(page.url().split('#')[0] + '#tour=2');
    await page.reload();
    assert.equal(await page.locator('#tour').isVisible(), false);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test("reset uses the map's own viewBox", async () => {
  assert.equal(LONG_TITLE.length, 80);
  const {page, errors, ctx} = await open(buildPage(wide()));
  try {
    const svg = page.locator('svg#map');
    assert.equal(await svg.getAttribute('viewBox'), '0 0 2000 700');
    await id(page, 'zoom-in').click();
    assert.notEqual(await svg.getAttribute('viewBox'), '0 0 2000 700');
    await id(page, 'zoom-reset').click();
    await page.waitForTimeout(800);
    assert.equal(await svg.getAttribute('viewBox'), '0 0 2000 700');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('hash links open the right state', async () => {
  const url = buildPage(demo());
  const ctx = await browser.newContext({viewport: VIEWPORT});
  try {
    let {page, errors} = await open(url + '#risks', ctx);
    assert.equal(await pressed(page, 'tab-risks'), 'true');
    assert.equal(await page.locator('svg#map').getAttribute('class'), 'risks');
    assert.deepEqual(errors, [], '#risks');
    ({page, errors} = await open(url + '#flows=backup', ctx));
    assert.equal(await pressed(page, 'tab-flows'), 'true');
    assert.equal(await pressed(page, 'flow-backup'), 'true');
    assert.equal(await id(page, 'flow-step-0').count(), 1, 'flow steps carry test ids');
    assert.deepEqual(errors, [], '#flows=backup');
    ({page, errors} = await open(url + '#tour=2', ctx));
    assert.ok(await page.getByRole('dialog', {name: 'Guided tour'}).isVisible());
    assert.match(await page.locator('#tour').innerText(), /The portal[\s\S]*2 of 3/);
    assert.equal(await pressed(page, 'flow-login'), 'true');
    await id(page, 'tour-next').click();
    assert.equal(await pressed(page, 'tab-risks'), 'true');
    assert.equal(await pressed(page, 'chip-prio-Urgent'), 'true');
    assert.equal(await id(page, 'tour-next').innerText(), 'Finish');
    await id(page, 'tour-prev').click();
    await id(page, 'tour-close').click();
    assert.equal(await page.locator('#tour').isVisible(), false);
    assert.equal(await pressed(page, 'tab-map'), 'true');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('hashes naming Object.prototype keys open the home tab', async () => {
  const url = buildPage(demo());
  const ctx = await browser.newContext({viewport: VIEWPORT});
  try {
    for (const hash of ['#constructor', '#__proto__', '#toString', '#hasOwnProperty']) {
      const {page, errors} = await open(url + hash, ctx);
      assert.equal(await pressed(page, 'tab-map'), 'true', hash);
      await id(page, 'node-web').click();
      assert.equal(await page.locator('aside .card h2').first().innerText(), 'Web portal', hash);
      assert.deepEqual(errors, [], hash);
    }
  } finally {
    await ctx.close();
  }
});

test('ids named constructor and __proto__ work', async () => {
  const url = buildPage(protoIds());
  const ctx = await browser.newContext({viewport: VIEWPORT});
  try {
    let {page, errors} = await open(url + '#constructor', ctx);
    assert.equal(await pressed(page, 'tab-constructor'), 'true');
    assert.ok(await id(page, 'constructor-row').count() > 0, 'explorer rows load');
    await id(page, 'constructor-view-groups').click();
    assert.ok(await page.locator('[data-testid^="constructor-group-"]').count() > 0);
    await id(page, 'tab-map').click();
    await id(page, 'node-__proto__').click();
    assert.equal(await page.locator('aside .card h2').first().innerText(), 'Web portal');
    assert.equal(await page.locator('aside .finding').count(), 1, 'its finding is listed');
    await id(page, 'tab-risks').click();
    await id(page, 'finding-__proto__').click();
    await id(page, 'tab-flows').click();
    assert.equal(await pressed(page, 'flow-constructor'), 'true');
    assert.deepEqual(errors, [], '#constructor');
    ({page, errors} = await open(url + '#flows=constructor', ctx));
    assert.equal(await pressed(page, 'flow-constructor'), 'true');
    assert.deepEqual(errors, [], '#flows=constructor');
    ({page, errors} = await open(url + '#tour', ctx));
    assert.equal(await pressed(page, 'tab-tour'), 'true', 'a tab named tour wins over #tour');
    assert.equal(await page.locator('#tour').isVisible(), false);
    assert.deepEqual(errors, [], '#tour');
  } finally {
    await ctx.close();
  }
});

test('theme and panel width survive a reload under infra-map:<id>: keys', async () => {
  const {page, errors, ctx} = await open(buildPage(demo()));
  const width = () => page.locator('aside').evaluate(el => el.offsetWidth);
  try {
    assert.equal(await width(), 400);
    await id(page, 'theme').click();
    await id(page, 'panel-resizer').focus();
    await page.keyboard.press('ArrowLeft');
    assert.equal(await width(), 424);
    await id(page, 'tab-risks').click();
    assert.equal(await width(), 1080, 'risks has its own width class, clamped to 75%');
    await page.reload();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'dark');
    assert.equal(await width(), 424);
    const keys = await page.evaluate(() => Object.keys(localStorage).sort());
    assert.deepEqual(keys, ['infra-map:demo:panel', 'infra-map:demo:theme']);
    await id(page, 'panel-collapse').click();
    assert.equal(await page.locator('aside').isVisible(), false);
    await page.reload();
    assert.equal(await page.locator('aside').isVisible(), false);
    await id(page, 'zoom-out').click();
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('tampered panel storage is ignored and the panel still resizes', async () => {
  const url = buildPage(demo()) + '#people';
  const bad = ['{"widths": null}', '{"widths": "x"}', '{"widths": 5}', '{"widths": [1]}',
    '{"widths": {"400": "wide", "640": -3}}', '{"collapsed": "yes"}', '5', 'null', '"x"', '[]',
    '{not json'];
  for (const raw of bad) {
    const ctx = await browser.newContext({viewport: VIEWPORT});
    await ctx.addInitScript(`localStorage.setItem('infra-map:demo:panel', ${JSON.stringify(raw)})`);
    const {page, errors} = await open(url, ctx);
    const width = () => page.locator('aside').evaluate(el => el.offsetWidth);
    try {
      assert.equal(await pressed(page, 'tab-people'), 'true', raw);
      assert.ok(await id(page, 'people-row').count() > 0, raw);
      assert.equal(await page.locator('aside').isVisible(), true, raw);
      const before = await width();
      await id(page, 'panel-resizer').focus();
      await page.keyboard.press('ArrowLeft');
      assert.equal(await width(), before + 24, raw);
      await id(page, 'panel-resizer').dblclick();
      assert.equal(await width(), before, raw);
      assert.deepEqual(errors, [], raw);
    } finally {
      await ctx.close();
    }
  }
});

test('a finding with no boxes can be clicked', async () => {
  const doc = demo();
  doc.map.findings.find(f => f.id === 'f1').n = [];
  const {page, errors, ctx} = await open(buildPage(doc) + '#risks');
  try {
    const svg = page.locator('svg#map'), home = await svg.getAttribute('viewBox');
    await id(page, 'finding-f1').click();
    await page.waitForTimeout(800);
    assert.equal(await svg.getAttribute('viewBox'), home);
    assert.equal(await page.locator('svg#map .node.hl').count(), 0);
    await id(page, 'finding-f2').click();
    await page.waitForTimeout(800);
    assert.notEqual(await svg.getAttribute('viewBox'), home, 'other findings still zoom');
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

// Opens the demo, or `doc`, on its charts tab.
async function charts(doc = demo()) {
  const opened = await open(buildPage(doc));
  await id(opened.page, 'tab-charts').click();
  return opened;
}
const chartsTab = doc => doc.tabs.find(t => t.id === 'charts');
const sectionsOf = (doc, type) => chartsTab(doc).sections.filter(s => s.type === type);
const chart = (page, type, n = 0) => page.locator(`aside [data-testid^="chart-${type}-"]`).nth(n);

test('charts draw one mark per datum', async () => {
  const {page, errors, ctx} = await charts();
  try {
    assert.equal(await chart(page, 'columns', 0).locator('rect').count(), 7);
    const stacked = chart(page, 'columns', 1);
    assert.equal(await stacked.locator('rect').count(), 48);
    // The last series sits at the bottom of each stack.
    const low = await stacked.locator('rect').nth(1).evaluate(r => +r.getAttribute('y') +
      +r.getAttribute('height'));
    assert.equal(low, 120);
    assert.equal(await chart(page, 'bars').locator('rect').count(), 5);
    const widths = await chart(page, 'stackbar').locator('rect')
      .evaluateAll(rs => rs.map(r => +r.getAttribute('width')));
    assert.equal(widths.length, 3);
    assert.ok(Math.abs(widths.reduce((a, b) => a + b, 0) - 360) < 0.5, String(widths));
    const fills = await page.locator('aside [data-testid^="chart-meters-"] .bar i')
      .evaluateAll(is => is.map(i => [i.style.width, i.offsetWidth / i.parentNode.offsetWidth]));
    assert.deepEqual(fills.map(f => f[0]), ['80%']);
    assert.ok(Math.abs(fills[0][1] - 0.8) < 0.01);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('charts carry their aria labels and tooltips', async () => {
  const doc = demo();
  const [days] = sectionsOf(doc, 'columns');
  Object.assign(days, {title: HOSTILE, aria: HOSTILE});
  days.data[0].tip = HOSTILE;
  sectionsOf(doc, 'bars')[0].data[0].label = HOSTILE;
  sectionsOf(doc, 'stackbar')[0].parts[0].label = HOSTILE;
  sectionsOf(doc, 'meters')[0].items[0].label = HOSTILE;
  const {page, errors, ctx} = await charts(doc);
  try {
    const svgs = page.locator('aside svg');
    assert.equal(await svgs.count(), 4);
    const want = chartsTab(doc).sections.filter(s => s.aria).map(s => s.aria);
    assert.deepEqual(await svgs.evaluateAll(ss => ss.map(s => s.getAttribute('role'))),
      ['img', 'img', 'img', 'img']);
    assert.deepEqual(await svgs.evaluateAll(ss => ss.map(s => s.getAttribute('aria-label'))),
      want);
    const titles = await page.locator('aside svg rect').evaluateAll(rs =>
      rs.map(r => r.querySelector('title')?.textContent ?? null));
    assert.ok(titles.every(t => t), 'every mark has a tooltip');
    assert.equal(titles[0], HOSTILE);
    assert.equal(titles[1], days.data[1].tip);
    const text = await page.locator('aside').textContent();
    assert.equal(text.split(HOSTILE).length - 1, 7,
      'title, tip, bar label and tooltip, stack tooltip and legend, meter');
    assert.equal(await page.locator('img').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('a chart with empty data renders its title and no marks, without errors', async () => {
  const doc = demo();
  for (const s of sectionsOf(doc, 'columns')) s.data = [];
  sectionsOf(doc, 'bars')[0].data = [];
  sectionsOf(doc, 'stackbar')[0].parts = [];
  sectionsOf(doc, 'meters')[0].items = [];
  const {page, errors, ctx} = await charts(doc);
  try {
    const heads = await page.locator('aside h3').allInnerTexts();
    for (const s of chartsTab(doc).sections.filter(s => s.title)) {
      assert.ok(heads.some(h => h.toLowerCase() === s.title.toLowerCase()), s.title);
    }
    assert.equal(await page.locator('aside svg rect, aside .bar').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await ctx.close();
  }
});

test('values of 0 and a max of 0 do not produce NaN attributes', async () => {
  const maxZero = demo();
  for (const s of [...sectionsOf(maxZero, 'columns'), ...sectionsOf(maxZero, 'bars')]) s.max = 0;
  const allZero = demo();
  for (const s of sectionsOf(allZero, 'columns')) {
    delete s.max;
    for (const d of s.data) d.values = d.values.map(() => 0);
  }
  const bars = sectionsOf(allZero, 'bars')[0];
  delete bars.max;
  bars.data.forEach(d => { d.value = 0 });
  sectionsOf(allZero, 'stackbar')[0].parts.forEach(p => { p.value = 0 });
  sectionsOf(allZero, 'meters')[0].items[0].percent = 0;
  const wideGap = demo();
  for (const s of sectionsOf(wideGap, 'columns')) s.gap = 400;
  for (const doc of [maxZero, allZero, wideGap]) {
    const {page, errors, ctx} = await charts(doc);
    try {
      const bad = await page.locator('aside svg *').evaluateAll(es => es.flatMap(e =>
        [...e.attributes].filter(a => /NaN|Infinity/.test(a.value) ||
          (/^(width|height)$/.test(a.name) && +a.value < 0)).map(a => a.name)));
      assert.deepEqual(bad, []);
      assert.equal(await page.locator('aside svg rect').count(), 7 + 48 + 5 + 3);
      assert.deepEqual(errors, []);
    } finally {
      await ctx.close();
    }
  }
});
