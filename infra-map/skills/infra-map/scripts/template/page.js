'use strict';
/* ---------- data: everything drawn below comes from map.json ---------- */
const MAP = JSON.parse(document.getElementById('map-data').textContent);
const M = MAP.map, NODES = M.nodes, FLOWS = M.flows, FINDINGS = M.findings, TOUR = M.tour;
const HOME = M.viewBox.slice();
const SEVS = ['Critical', 'High', 'Medium', 'Low', 'Unrated'];
const PRIOS = ['Urgent', 'P0', 'P1', 'P2', 'P3'];
const COLORS = new Set(['f1', 'f2', 'f3', 'f4', 'f5', 'ok', 'crit', 'high', 'med', 'low', 'unr',
  'nogo', 'dead']);
const SEVRANK = Object.fromEntries(SEVS.map((s, i) => [s, i]));
const SEVCOL = {Critical: 'var(--crit)', High: 'var(--high)', Medium: 'var(--med)',
  Low: 'var(--low)', Unrated: 'var(--unr)'};
const STORE = 'infra-map:' + MAP.meta.id + ':';
// Id tables are Maps, so an id or a hash such as `constructor` never reaches Object.prototype.
const tabById = new Map(MAP.tabs.map(t => [t.id, t]));
const modeTab = mode => MAP.tabs.find(t => t.mode === mode);
const HOME_TAB = (modeTab('topology') || MAP.tabs[0]).id;

/* ---------- helpers shared with the section renderers ---------- */
const esc = s => String(s ?? '').replace(/[&<>"']/g,
  c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// Escapes, then renders `code` spans and **bold** outside them.
function rich(text) {
  return String(text ?? '').split(/(`[^`]+`)/).map((part, i) => i % 2
    ? '<code>' + esc(part.slice(1, -1)) + '</code>'
    : esc(part).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>')).join('');
}
const isPlain = v => !!v && typeof v === 'object' && !Array.isArray(v);
const color = token => COLORS.has(token) ? `var(--${token})` : 'var(--unr)';
const readStore = (key, fallback) => {
  try { return localStorage.getItem(STORE + key) ?? fallback } catch (e) { return fallback }
};
const writeStore = (key, value) => {
  try { localStorage.setItem(STORE + key, value) } catch (e) { /* storage blocked */ }
};

/* ---------- header ---------- */
document.querySelector('h1').insertBefore(document.createTextNode(MAP.meta.title),
  document.getElementById('subtitle'));
document.getElementById('subtitle').textContent = MAP.meta.subtitle;
{
  const nav = document.querySelector('nav'), before = document.getElementById('themeBtn');
  for (const tab of MAP.tabs) {
    const b = document.createElement('button');
    b.dataset.tab = tab.id;
    b.dataset.testid = 'tab-' + tab.id;
    b.setAttribute('aria-pressed', 'false');
    b.textContent = tab.title;
    nav.insertBefore(b, before);
  }
}
document.getElementById('tourBtn').hidden = !TOUR.length;

/* ---------- map drawing ---------- */
const NS = 'http://www.w3.org/2000/svg';
const svg = document.getElementById('map'), panel = document.getElementById('panel');
svg.setAttribute('viewBox', HOME.join(' '));
svg.setAttribute('aria-label', MAP.meta.mapLabel);
const byId = new Map(NODES.map(n => [n.id, n]));
const mk = (tag, at, p) => {
  const e = document.createElementNS(NS, tag);
  for (const k in at) e.setAttribute(k, at[k]);
  if (p) p.appendChild(e);
  return e;
};

function anchor(n, s) {
  const [side, v] = s.split(':'), c = v === undefined ? null : +v;
  if (side === 'l') return [n.x, c ?? n.y + n.h / 2];
  if (side === 'r') return [n.x + n.w, c ?? n.y + n.h / 2];
  if (side === 't') return [c ?? n.x + n.w / 2, n.y];
  return [c ?? n.x + n.w / 2, n.y + n.h];
}
function route(e) {
  const A = byId.get(e.a), B = byId.get(e.b), p = anchor(A, e.sa), q = anchor(B, e.sb);
  let via = e.via;
  if (!via) {
    const h1 = 'lr'.includes(e.sa[0]), h2 = 'lr'.includes(e.sb[0]);
    if (h1 && h2) { const mx = (p[0] + q[0]) / 2; via = [[mx, p[1]], [mx, q[1]]] }
    else if (!h1 && !h2) { const my = (p[1] + q[1]) / 2; via = [[p[0], my], [q[0], my]] }
    else via = h1 ? [[q[0], p[1]]] : [[p[0], q[1]]];
  }
  return [p, ...via, q].filter((pt, i, a) => i === 0 || pt[0] !== a[i - 1][0] ||
    pt[1] !== a[i - 1][1]);
}
const ptsToD = pts => 'M' + pts.map(p => p.join(',')).join('L');
const segLen = (a, b) => Math.hypot(b[0] - a[0], b[1] - a[1]);
function longestMid(pts) {
  let best = 0, m = pts[0];
  for (let i = 1; i < pts.length; i++) {
    const d = segLen(pts[i - 1], pts[i]);
    if (d > best) {
      best = d;
      m = [(pts[i][0] + pts[i - 1][0]) / 2, (pts[i][1] + pts[i - 1][1]) / 2];
    }
  }
  return m;
}
function segMax(pts) {
  let m = 0;
  for (let i = 1; i < pts.length; i++) m = Math.max(m, segLen(pts[i - 1], pts[i]));
  return m;
}

const gRegions = mk('g', {}, svg), gEdges = mk('g', {}, svg), gNodes = mk('g', {}, svg),
  gFlow = mk('g', {}, svg);
mk('defs', {}, svg).innerHTML = '<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" ' +
  'markerWidth="7" markerHeight="7" orient="auto-start-reverse">' +
  '<path d="M0,0L10,5L0,10z" fill="context-stroke"/></marker>';

const nodeEls = new Map();
function drawNode(n) {
  if (n.kind === 'region') {
    const g = mk('g', {class: 'region'}, gRegions);
    mk('rect', {x: n.x, y: n.y, width: n.w, height: n.h, rx: 14}, g);
    if (n.label) mk('text', {class: 'lbl', x: n.x + 12, y: n.y + 18}, g).textContent = n.label;
    return null;
  }
  if (n.kind === 'group') {
    const g = mk('g', {class: 'group node', tabindex: 0, 'data-id': n.id,
      'data-testid': 'node-' + n.id}, gRegions);
    mk('rect', {x: n.x, y: n.y, width: n.w, height: n.h, rx: 12}, g);
    const label = n.label || '';
    mk('text', {class: 'lbl', x: n.x + 14, y: n.y + 19}, g).textContent = label;
    // Label width is estimated at 8.3 px per character.
    if (n.sub) {
      mk('text', {class: 'sub', x: n.x + 14 + label.length * 8.3 + 10, y: n.y + 19}, g)
        .textContent = n.sub;
    }
    return g;
  }
  const g = mk('g', {class: 'node ' + n.kind, tabindex: 0, 'data-id': n.id, role: 'button',
    'aria-label': n.t || '', 'data-testid': 'node-' + n.id}, gNodes);
  mk('rect', {class: 'halo', x: n.x - 4, y: n.y - 4, width: n.w + 8, height: n.h + 8, rx: 12}, g);
  mk('rect', {class: 'box', x: n.x, y: n.y, width: n.w, height: n.h, rx: 9}, g);
  const dot = n.kind === 'dead' ? 'var(--dead)' : n.kind === 'risk' ? 'var(--high)' : 'var(--ok)';
  mk('circle', {cx: n.x + 13, cy: n.y + 17, r: 4.5, fill: dot}, g);
  mk('text', {class: 't', x: n.x + 24, y: n.y + 22}, g).textContent = n.t || '';
  (n.s || []).forEach((s, i) => {
    mk('text', {class: 's', x: n.x + 24, y: n.y + 39 + i * 17}, g).textContent = s;
  });
  return g;
}
for (const n of NODES) {
  const g = drawNode(n);
  if (g) { nodeEls.set(n.id, g); bindNode(g, n) }
}
const findingsOf = id => FINDINGS.filter(f => f.n.includes(id));
// risk badges and halos
for (const n of NODES) {
  const el = nodeEls.get(n.id);
  if (!el) continue;
  const fs = findingsOf(n.id).sort((a, b) => SEVRANK[a.sev] - SEVRANK[b.sev]);
  if (!fs.length) { el.classList.add('clean'); continue }
  const col = SEVCOL[fs[0].sev];
  el.querySelector('.halo')?.setAttribute('stroke', col);
  const b = mk('g', {class: 'badge'}, el);
  mk('circle', {cx: n.x + n.w - 4, cy: n.y + 4, r: 11, fill: col}, b);
  mk('text', {x: n.x + n.w - 4, y: n.y + 8}, b).textContent = fs.length;
}

function drawEdge(e, parent, stroke, cls, num) {
  const pts = route(e), g = mk('g', {class: 'edge ' + (cls || '')}, parent);
  const p = mk('path', {class: 'base', d: ptsToD(pts), 'marker-end': 'url(#ah)'}, g);
  if (stroke) p.style.stroke = stroke;
  if (e.lb && (e.lp || segMax(pts) >= 80)) {
    const [x, y] = e.lp || longestMid(pts);
    const t = mk('text', {x, y: y + 4, 'text-anchor': 'middle'}, g);
    t.textContent = e.lb;
    // Label width is estimated at 6.3 px per character.
    const w = e.lb.length * 6.3 + 10;
    g.insertBefore(mk('rect', {class: 'lb', x: x - w / 2, y: y - 9, width: w, height: 17, rx: 4}),
      t);
  }
  if (num) {
    const a = pts[pts.length - 2], b = pts[pts.length - 1], L = segLen(a, b);
    const k = L < 60 ? .5 : 1 - 26 / L;
    const c = [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k], d = mk('g', {class: 'num'}, g);
    mk('circle', {cx: c[0], cy: c[1], r: 9, fill: stroke, stroke: 'var(--bg)',
      'stroke-width': 2}, d);
    mk('text', {x: c[0], y: c[1] + 4, 'text-anchor': 'middle', 'font-size': 11,
      'font-weight': 800, fill: '#0a0f1d'}, d).textContent = num;
  }
  g.dataset.a = e.a;
  g.dataset.b = e.b;
  return {g, pts};
}
M.edges.forEach(e => drawEdge(e, gEdges));

/* ---------- state ---------- */
const S = {tab: HOME_TAB, flow: null, sel: null, riskFilter: {sev: null, p: null}};
function setFocus(ids) {
  svg.classList.toggle('focus', !!ids);
  for (const [id, el] of nodeEls) el.classList.toggle('hl', !!ids && ids.includes(id));
}
function showFlow(id) {
  S.flow = id;
  gFlow.innerHTML = '';
  const f = FLOWS.find(x => x.id === id);
  if (!f) { setFocus(null); return }
  const stroke = color(f.color), ids = new Set();
  let t = 0;
  f.steps.forEach((s, i) => {
    const {g, pts} = drawEdge(s, gFlow, stroke, 'flow hl', i + 1);
    g.dataset.step = i;
    ids.add(s.a);
    ids.add(s.b);
    const d = ptsToD(pts), len = pts.reduce((a, p, j) => j ? a + segLen(pts[j - 1], p) : 0, 0);
    const dur = Math.max(1.2, len / 220);
    for (let k = 0; k < 2; k++) {
      const c = mk('circle', {r: 5, fill: stroke});
      g.insertBefore(c, g.querySelector('.num'));
      c.style.filter = 'drop-shadow(0 0 5px ' + stroke + ')';
      mk('animateMotion', {path: d, dur: dur + 's', begin: -(t + k * dur / 2) + 's',
        repeatCount: 'indefinite', rotate: 'auto'}, c);
    }
    t += 0.5;
  });
  gEdges.querySelectorAll('.edge').forEach(g => g.classList.add('dim'));
  setFocus([...ids]);
}
function clearFlow() {
  S.flow = null;
  gFlow.innerHTML = '';
  gEdges.querySelectorAll('.edge').forEach(g => g.classList.remove('dim'));
  setFocus(null);
}
function setTab(id, opts = {}) {
  S.tab = id;
  if (PW.collapsed && !opts.init) { PW.collapsed = false; savePW() }
  document.querySelectorAll('nav [data-tab]').forEach(b => b.setAttribute('aria-pressed',
    b.dataset.tab === id));
  const mode = tabById.get(id).mode;
  svg.classList.toggle('risks', mode === 'risks');
  if (mode !== 'flows') clearFlow();
  if (mode === 'flows' && !S.flow && !opts.noAuto && FLOWS.length) showFlow(FLOWS[0].id);
  renderPanel();
}

/* ---------- panel ---------- */
const findingRow = f => `<div class="card finding" data-f="${esc(f.id)}" ` +
  `data-testid="finding-${esc(f.id)}"><span class="sev ${esc(f.sev)}">${esc(f.sev)}</span>` +
  `<span class="prio">${esc(f.p)}</span>
  <div class="t">${esc(f.id)}: ${esc(f.t)}</div>${f.l ? `<div style="font-size:12px;` +
  `margin:2px 0">Likelihood <b>${esc(f.l)}</b> · Blast radius <b>${esc(f.b)}</b></div>` : ''}` +
  `<div style="color:var(--dim);font-size:12.5px">${rich(f.fix)}</div></div>`;
function nodeTable(t) {
  const head = t.head.map(x => `<th>${esc(x)}</th>`).join('');
  const rows = t.rows.map(r => `<tr>${r.map((x, i) =>
    `<td class="${i ? '' : 'mono nw'}">${esc(x)}</td>`).join('')}</tr>`).join('');
  return `<h3>${esc(t.title)}</h3><table class="pl"><thead><tr>${head}</tr></thead>` +
    `<tbody>${rows}</tbody></table><p class="src">${rich(t.note)}</p>`;
}
function nodeCard(n) {
  const fs = findingsOf(n.id), facts = n.facts || [];
  const link = n.link ? `<button class="btn" data-goto="${esc(n.link.tab)}" ` +
    `data-testid="card-link">${esc(n.link.label)}</button> ` : '';
  return `<div class="card"><h2>${esc(n.t || n.label)}</h2>
   ${facts.length ? `<ul>${facts.map(f => `<li>${rich(f)}</li>`).join('')}</ul>` : ''}
   ${n.table ? nodeTable(n.table) : ''}
   ${fs.length ? '<h3>Findings here</h3>' + fs.map(findingRow).join('') : ''}
   ${n.src ? `<div class="src">Source: ${rich(n.src)}</div>` : ''}
   <p>${link}<button class="btn" id="closeSel" data-testid="card-close">Close</button></p></div>`;
}

// One renderer per section type: RENDER[type](section, ctx) returns HTML.
const RENDER = {};
// Hooks run after the panel is filled: AFTER[type](section, panelElement).
const AFTER = {};
const SWATCH = {box: 'border-color:var(--boxb);background:var(--box)',
  dead: 'border-color:var(--deadb);border-style:dashed',
  actor: 'border-color:var(--actb);background:var(--actf)',
  offsite: 'border-color:var(--offb);background:var(--offf)',
  risk: 'border-color:var(--riskb)'};
const DIM = 'font-size:12.5px;color:var(--dim)';
// A level 2 heading below other sections of its tab gets space above it.
RENDER.heading = (s, {tab}) => {
  const h = s.level === 3 ? 'h3' : 'h2', later = h === 'h2' && tab.sections.indexOf(s) > 0;
  return `<${h}${later ? ' style="margin-top:22px"' : ''}>${esc(s.text)}</${h}>`;
};
RENDER.text = s => `<p${s.dim ? ` style="${DIM}"` : ''}>${rich(s.text)}</p>`;
RENDER.list = s => `<ul>${s.items.map(i => `<li>${rich(i)}</li>`).join('')}</ul>`;
RENDER.legend = s => '<div class="legend">' + s.items.map(i => {
  const style = i.swatch ? SWATCH[i.swatch] : `background:${color(i.color)};` +
    `border-color:${color(i.color)}`;
  return `<span class="sw" style="${style}"></span><span>${esc(i.label)}</span>`;
}).join('') + '</div>';
RENDER.note = s => `<div class="src">${rich(s.text)}</div>`;
RENDER.flows = (s, {state}) => {
  let h = `<h2>${esc(s.title)}</h2><p>${rich(s.intro)}</p>`;
  for (const f of FLOWS) {
    h += `<button class="flowbtn" data-flow="${esc(f.id)}" data-testid="flow-${esc(f.id)}" ` +
      `aria-pressed="${state.flow === f.id}" style="color:${color(f.color)}">` +
      `<b>${esc(f.name)}</b><small>${rich(f.desc)}</small></button>`;
  }
  const f = FLOWS.find(x => x.id === state.flow);
  if (f) {
    h += `<h3>${esc(f.name)}, step by step</h3><ol class="steps">` +
      f.steps.map((st, i) => `<li data-step="${i}" data-testid="flow-step-${i}">` +
      `${rich(st.tx)}</li>`).join('') + '</ol>';
  }
  return h;
};
RENDER.findings = (s, {state}) => {
  const rf = state.riskFilter;
  let h = `<h2>${esc(s.title)}</h2><p>${rich(s.intro)}</p>`;
  if (FINDINGS.length) {
    h += '<div class="chips">' + SEVS.map(v => `<button class="chip" data-sev="${v}" ` +
      `data-testid="chip-sev-${v}" aria-pressed="${rf.sev === v}">${v}</button>`).join('') +
      '</div><div class="chips">' + PRIOS.map(v => `<button class="chip" data-p="${v}" ` +
      `data-testid="chip-prio-${v}" aria-pressed="${rf.p === v}">${v}</button>`).join('') +
      '</div>';
    const list = FINDINGS.filter(f => (!rf.sev || f.sev === rf.sev) && (!rf.p || f.p === rf.p))
      .sort((a, b) => SEVRANK[a.sev] - SEVRANK[b.sev]);
    h += list.map(findingRow).join('') || '<p>No findings match.</p>';
  }
  return h + `<div class="src">${rich(s.note)}</div>`;
};
const unsupported = s => `<p class="src">Unsupported section: ${esc(s.type)}</p>`;

function renderPanel() {
  const tab = tabById.get(S.tab), ctx = {tab, state: S};
  let h = S.sel ? nodeCard(byId.get(S.sel)) : '';
  for (const sec of tab.sections) h += (RENDER[sec.type] || unsupported)(sec, ctx);
  panel.innerHTML = h;
  applyWidth();
  for (const sec of tab.sections) AFTER[sec.type]?.(sec, panel);
}

/* ---------- side panel width: one remembered width per default width ---------- */
const DEFAULT_WIDTH = 400;
// Stored state may be tampered with: keep a boolean and positive finite widths only.
const PW = {collapsed: false, widths: Object.create(null)};
try {
  const raw = JSON.parse(readStore('panel', '{}'));
  if (isPlain(raw) && typeof raw.collapsed === 'boolean') PW.collapsed = raw.collapsed;
  for (const [k, w] of Object.entries(isPlain(raw?.widths) ? raw.widths : {})) {
    if (Number.isFinite(w) && w > 0) PW.widths[k] = w;
  }
} catch (e) { /* bad JSON */ }
const savePW = () => writeStore('panel', JSON.stringify(PW));
const wKey = () => String(tabById.get(S.tab).width || DEFAULT_WIDTH);
const clampW = w => Math.round(Math.min(Math.max(w, 280), window.innerWidth * 0.75));
const panelW = () => PW.widths[wKey()] ?? +wKey();
const setPanelW = w => { PW.widths[wKey()] = w };
function applyWidth() {
  panel.style.width = clampW(panelW()) + 'px';
  const m = document.querySelector('main'), b = document.getElementById('collapseBtn');
  m.classList.toggle('collapsed', PW.collapsed);
  b.innerHTML = PW.collapsed ? '&#9666;' : '&#9656;';
  const t = PW.collapsed ? 'Show side panel' : 'Hide side panel';
  b.title = t;
  b.setAttribute('aria-label', t);
  document.getElementById('resizer').setAttribute('aria-valuenow', panelW());
}
{
  const rz = document.getElementById('resizer');
  let st = null;
  rz.addEventListener('pointerdown', e => {
    if (e.target.id === 'collapseBtn' || PW.collapsed) return;
    st = {x: e.clientX, w: panel.offsetWidth};
    rz.classList.add('drag');
    rz.setPointerCapture(e.pointerId);
    e.preventDefault();
  });
  rz.addEventListener('pointermove', e => {
    if (!st) return;
    setPanelW(clampW(st.w + st.x - e.clientX));
    applyWidth();
  });
  rz.addEventListener('pointerup', () => {
    if (!st) return;
    st = null;
    rz.classList.remove('drag');
    savePW();
  });
  rz.addEventListener('dblclick', e => {
    if (e.target.id === 'collapseBtn') return;
    delete PW.widths[wKey()];
    applyWidth();
    savePW();
  });
  rz.addEventListener('keydown', e => {
    if (e.target !== rz) return;
    const d = {ArrowLeft: 24, ArrowRight: -24}[e.key];
    if (d && !PW.collapsed) {
      setPanelW(clampW(panelW() + d));
      applyWidth();
      savePW();
      e.preventDefault();
    }
  });
  document.getElementById('collapseBtn').addEventListener('click', () => {
    PW.collapsed = !PW.collapsed;
    applyWidth();
    savePW();
  });
  window.addEventListener('resize', applyWidth);
}

/* ---------- events ---------- */
function bindNode(g, n) {
  const open = ev => {
    ev.stopPropagation();
    if (moved) return;
    S.sel = n.id;
    if (PW.collapsed) { PW.collapsed = false; savePW(); applyWidth() }
    nodeEls.forEach(e => e.classList.remove('sel'));
    g.classList.add('sel');
    renderPanel();
    panel.scrollTop = 0;
  };
  g.addEventListener('click', open);
  g.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') open(ev) });
}
document.querySelector('nav').addEventListener('click', e => {
  const b = e.target.closest('[data-tab]');
  if (b) { S.sel = null; setTab(b.dataset.tab) }
});
panel.addEventListener('click', e => {
  const gt = e.target.closest('[data-goto]');
  if (gt) {
    S.sel = null;
    setTab(gt.dataset.goto);
    history.replaceState(null, '', '#' + gt.dataset.goto);
    return;
  }
  if (e.target.id === 'closeSel') {
    S.sel = null;
    nodeEls.forEach(x => x.classList.remove('sel'));
    renderPanel();
    return;
  }
  const fb = e.target.closest('[data-flow]');
  if (fb) { showFlow(fb.dataset.flow); renderPanel(); return }
  const c = e.target.closest('.chip[data-sev], .chip[data-p]');
  if (c) {
    const rf = S.riskFilter;
    if (c.dataset.sev) rf.sev = rf.sev === c.dataset.sev ? null : c.dataset.sev;
    if (c.dataset.p) rf.p = rf.p === c.dataset.p ? null : c.dataset.p;
    renderPanel();
    return;
  }
  const f = e.target.closest('[data-f]');
  if (f) {
    const F = FINDINGS.find(x => x.id === f.dataset.f);
    // A finding with no boxes has nothing to focus or zoom to.
    if (F?.n.length) { setFocus(F.n); zoomTo(bboxOf(F.n)) }
  }
});
panel.addEventListener('mouseover', e => {
  const li = e.target.closest('[data-step]');
  gFlow.querySelectorAll('.edge').forEach(g => g.classList.toggle('dim',
    !!li && g.dataset.step !== li.dataset.step));
});
panel.addEventListener('mouseleave', () => {
  gFlow.querySelectorAll('.edge').forEach(g => g.classList.remove('dim'));
});

/* ---------- pan and zoom ---------- */
let vb = HOME.slice(), moved = false, anim = null;
const setVB = v => { vb = v; svg.setAttribute('viewBox', v.join(' ')) };
function zoomTo(t, ms = 650) {
  cancelAnimationFrame(anim);
  const s = vb.slice(), t0 = performance.now();
  const step = now => {
    const k = Math.min(1, (now - t0) / ms);
    const e = k < .5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
    setVB(k < 1 ? s.map((v, i) => v + (t[i] - v) * e) : t.slice());
    if (k < 1) anim = requestAnimationFrame(step);
  };
  anim = requestAnimationFrame(step);
}
// A finding's view is at least 5/14 by 17/48 of the map (500 by 340 on a 1400 by 960 map).
function bboxOf(ids) {
  const ns = ids.map(i => byId.get(i));
  const x = Math.min(...ns.map(n => n.x)) - 60, y = Math.min(...ns.map(n => n.y)) - 60;
  const X = Math.max(...ns.map(n => n.x + n.w)) + 60, Y = Math.max(...ns.map(n => n.y + n.h)) + 60;
  const w = Math.max(X - x, HOME[2] * 5 / 14), h = Math.max(Y - y, HOME[3] * 17 / 48);
  return [x - (w - (X - x)) / 2, y - (h - (Y - y)) / 2, w, h];
}
// Zoom stays between 1/5.6 and 2 times the map's own width (250 to 2800 on 1400).
function zoomAt(f, cx, cy) {
  const [x, y, w, h] = vb, nw = Math.min(HOME[2] * 2, Math.max(HOME[2] / 5.6, w * f));
  const nh = nw * h / w;
  setVB([cx - (cx - x) * nw / w, cy - (cy - y) * nh / h, nw, nh]);
}
function toSvg(ev) {
  const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(svg.getScreenCTM().inverse());
  return [p.x, p.y];
}
svg.addEventListener('wheel', ev => {
  ev.preventDefault();
  cancelAnimationFrame(anim);
  const [cx, cy] = toSvg(ev);
  zoomAt(ev.deltaY > 0 ? 1.12 : 1 / 1.12, cx, cy);
}, {passive: false});
let drag = null;
svg.addEventListener('pointerdown', ev => {
  drag = {x: ev.clientX, y: ev.clientY, vb: vb.slice()};
  moved = false;
});
window.addEventListener('pointermove', ev => {
  if (!drag) return;
  const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
  if (!moved && Math.hypot(dx, dy) < 4) return;
  moved = true;
  svg.classList.add('drag');
  cancelAnimationFrame(anim);
  const r = svg.getBoundingClientRect(), s = Math.max(drag.vb[2] / r.width, drag.vb[3] / r.height);
  setVB([drag.vb[0] - dx * s, drag.vb[1] - dy * s, drag.vb[2], drag.vb[3]]);
});
window.addEventListener('pointerup', () => {
  drag = null;
  svg.classList.remove('drag');
  setTimeout(() => { moved = false }, 0);
});
svg.addEventListener('dblclick', () => zoomTo(HOME));
document.getElementById('zoom').addEventListener('click', e => {
  const z = e.target.dataset.z;
  if (!z) return;
  const cx = vb[0] + vb[2] / 2, cy = vb[1] + vb[3] / 2;
  if (z === 'reset') zoomTo(HOME);
  else zoomAt(z === 'in' ? 1 / 1.3 : 1.3, cx, cy);
});

/* ---------- tour ---------- */
let ti = -1;
const tour = document.getElementById('tour'), $ = id => document.getElementById(id);
function tourGo(i) {
  ti = i;
  const s = TOUR[i];
  tour.classList.add('on');
  $('tourTitle').textContent = s.t;
  $('tourText').innerHTML = rich(s.x);
  $('tourStep').textContent = `${i + 1} of ${TOUR.length}`;
  $('tourPrev').disabled = i === 0;
  $('tourNext').textContent = i === TOUR.length - 1 ? 'Finish' : 'Next';
  S.sel = null;
  S.riskFilter = {sev: null, p: s.prio || null};
  const flowTab = modeTab('flows');
  if (s.flow && flowTab) { setTab(flowTab.id, {noAuto: true}); showFlow(s.flow); renderPanel() }
  else { setTab(s.tab || HOME_TAB); setFocus(s.hl || null) }
  zoomTo(s.view);
}
function endTour() {
  tour.classList.remove('on');
  ti = -1;
  setFocus(null);
  setTab(HOME_TAB);
  zoomTo(HOME);
}
$('tourBtn').onclick = () => TOUR.length && tourGo(0);
$('tourNext').onclick = () => ti < TOUR.length - 1 ? tourGo(ti + 1) : endTour();
$('tourPrev').onclick = () => ti > 0 && tourGo(ti - 1);
$('tourClose').onclick = endTour;
document.addEventListener('keydown', e => {
  if (ti < 0) return;
  if (e.key === 'ArrowRight') $('tourNext').click();
  if (e.key === 'ArrowLeft') $('tourPrev').click();
  if (e.key === 'Escape') endTour();
});

/* ---------- theme ---------- */
const themeBtn = $('themeBtn');
function setTheme(t) {
  if (t === 'dark') document.documentElement.dataset.theme = 'dark';
  else delete document.documentElement.dataset.theme;
  themeBtn.textContent = t === 'dark' ? 'Light theme' : 'Dark theme';
  writeStore('theme', t);
}
themeBtn.onclick = () => setTheme(document.documentElement.dataset.theme === 'dark'
  ? 'light' : 'dark');

/* ---------- start, once every part has registered its renderers ---------- */
function start() {
  setTheme(readStore('theme', 'light'));
  setTab(HOME_TAB, {init: true});
  // hash links: #<tab id>, #flows=<flow id>, #tour=<n>
  const [hk, hv] = location.hash.slice(1).split('=');
  const flowTab = modeTab('flows');
  if (hk === 'flows' && hv !== undefined && flowTab) {
    setTab(flowTab.id, {noAuto: true});
    showFlow(hv);
    renderPanel();
  } else if (hk === 'tour' && (hv !== undefined || !tabById.has(hk))) {
    const i = (+hv || 1) - 1;
    if (TOUR[i]) tourGo(i);
  } else if (tabById.has(hk)) setTab(hk);
}
