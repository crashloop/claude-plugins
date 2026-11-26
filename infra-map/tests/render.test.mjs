// Browser tests for the page template: run with `node --test` after `npm install`.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {chromium} from 'playwright-core';
import {HOSTILE, LONG_TITLE, buildPage, demo, hostile, sparse, wide} from './fixtures.mjs';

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
      assert.ok((await page.locator('aside').innerText()).trim().length > 0, tab.id);
    }
    await id(page, 'tab-map').click();
    assert.equal(await page.locator('aside h2').first().innerText(), 'Overview');
    assert.equal(await page.locator('aside b').first().innerText(), 'synthetic');
    await id(page, 'tab-charts').click();
    assert.match(await page.locator('aside').innerText(), /Unsupported section: columns/);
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
    ({page, errors} = await open(url + '#flows=backup', ctx));
    assert.equal(await pressed(page, 'tab-flows'), 'true');
    assert.equal(await pressed(page, 'flow-backup'), 'true');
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
