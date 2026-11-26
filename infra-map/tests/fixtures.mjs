// Builds the demo map and its test variants into a temp folder through build.py.
import {execFileSync} from 'node:child_process';
import {mkdtempSync, readFileSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPTS = path.join(HERE, '..', 'skills', 'infra-map', 'scripts');
const BUILD = path.join(SCRIPTS, 'build.py');
const DEMO = path.join(SCRIPTS, 'fixtures', 'demo', 'map.json');

export const HOSTILE = '<img src=x onerror=alert(1)>';
export const LONG_TITLE =
  'A node title that is exactly eighty characters long, made to stretch map labels.';

/** @return {object} A fresh copy of the demo map.json. */
export function demo() {
  return JSON.parse(readFileSync(DEMO, 'utf8'));
}

/** @return {object} The demo with a hostile node fact and finding title. */
export function hostile() {
  const doc = demo();
  doc.map.nodes.find(n => n.id === 'web').facts[0] = HOSTILE;
  doc.map.findings.find(f => f.n.includes('web')).t = HOSTILE;
  return doc;
}

/** @return {object} No flows, findings or tour; a tab without sections; a bare node. */
export function sparse() {
  const doc = demo();
  Object.assign(doc.map, {flows: [], findings: [], tour: []});
  const web = doc.map.nodes.find(n => n.id === 'web');
  for (const key of ['facts', 'src', 'table', 'link']) delete web[key];
  doc.tabs = doc.tabs.filter(t => ['map', 'flows', 'risks'].includes(t.id));
  doc.tabs[0].sections = [];
  doc.tabs[2].sections = doc.tabs[2].sections.filter(s => s.type === 'findings');
  return doc;
}

/**
 * The demo with ids that name Object.prototype keys: node `__proto__` (was web), flow, tab,
 * explorer and view `constructor` (were login and people), a region `constructor`, a finding
 * `__proto__`, and a tab whose id is `tour`.
 * @return {object} The document.
 */
export function protoIds() {
  const text = JSON.stringify(demo()).replaceAll('"web"', '"__proto__"')
    .replaceAll('"login"', '"constructor"').replaceAll('"people"', '"constructor"');
  const doc = JSON.parse(text);
  doc.map.nodes.push({id: 'constructor', kind: 'region', x: 900, y: 500, w: 80, h: 60,
    label: 'R'});
  doc.map.findings.find(f => f.id === 'f4').id = '__proto__';
  doc.tabs.push({id: 'tour', title: 'Tour tab', sections: [{type: 'text', text: 'Tour tab'}]});
  return doc;
}

/** @return {object} A 2000 by 700 map with one 80-character node title. */
export function wide() {
  const doc = demo();
  doc.map.viewBox = [0, 0, 2000, 700];
  doc.map.nodes.find(n => n.id === 'db').t = LONG_TITLE;
  return doc;
}

/**
 * Writes `doc` to a new temp folder and builds map.html there.
 * @param {object} doc A map.json document.
 * @param {string[]} flags Extra build.py flags, such as '--embed-private'.
 * @return {string} The file URL of the built page.
 */
export function buildPage(doc, flags = []) {
  const dir = mkdtempSync(path.join(tmpdir(), 'infra-map-'));
  const src = path.join(dir, 'map.json');
  writeFileSync(src, JSON.stringify(doc));
  execFileSync('python3', ['-I', BUILD, src, ...flags], {stdio: 'pipe'});
  return pathToFileURL(path.join(dir, 'map.html')).href;
}

/** @return {object} The explorer section of `doc` (the demo has one). */
export function explorerOf(doc) {
  return doc.tabs.flatMap(t => t.sections).find(s => s.type === 'explorer');
}
