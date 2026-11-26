/* ---------- explorer sections: a searchable, sortable table over inline or private rows ------ */
// Inlined after sections.js. The block keeps every name here out of the shared scope.
{
  const DAY = 86400000;
  const collator = new Intl.Collator(undefined, {numeric: true, sensitivity: 'base'});
  const STATUS_CHIPS = ['all', 'ok', 'soon', 'expired'];
  const NUMERIC_AGG = ['rows', 'filled', 'status'];
  const priv = window.INFRA_MAP_PRIVATE;
  // A private file from another build is ignored, as if it were missing.
  const privRows = priv && priv.build === MAP.build && priv.rows ? priv.rows : {};
  const EX = new Map();
  // Stored widths may be tampered with: keep plain objects of positive finite numbers only.
  const plain = v => !!v && typeof v === 'object' && !Array.isArray(v);
  const colw = Object.create(null);
  try {
    const raw = JSON.parse(readStore('colw', '{}'));
    for (const [slot, ws] of Object.entries(plain(raw) ? raw : {})) {
      if (!plain(ws)) continue;
      colw[slot] = Object.assign(Object.create(null), Object.fromEntries(Object.entries(ws)
        .filter(([, w]) => Number.isFinite(w) && w > 0)));
    }
  } catch (e) { /* bad JSON */ }
  const saveColw = () => writeStore('colw', JSON.stringify(colw));

  const filled = c => c !== '' && c != null;
  function statusOf(cell, soonDays, now) {
    if (typeof cell !== 'string' || !cell) return 'none';
    const t = Date.parse(cell);
    if (Number.isNaN(t)) return 'none';
    const d = Math.floor((t - now) / DAY);
    return d < 0 ? 'expired' : d <= soonDays ? 'soon' : 'ok';
  }
  function rowsOf(view) {
    if (Array.isArray(view.rows)) return view.rows;
    const r = view.private && Object.hasOwn(privRows, view.private) && privRows[view.private];
    return Array.isArray(r) ? r : null;
  }
  const shown = v => v.columns.filter(c => !c.hidden);
  // A data view's rows with the lower-cased search text of their shown cells, and status.
  function prepare(sec, view, rows, now) {
    const col = new Map(view.columns.map((c, i) => [c.key, i]));
    const si = sec.status ? col.get(sec.status.key) : undefined;
    const seen = shown(view).map(c => col.get(c.key));
    const items = rows.map(cells => ({cells, text: seen.map(i => String(cells[i]).toLowerCase()),
      status: si === undefined ? null : statusOf(cells[si], sec.status.soonDays, now)}));
    return {view, col, si, items};
  }
  // State per explorer, made on first render; statuses use the clock at that moment.
  function stateOf(sec) {
    if (EX.has(sec.id)) return EX.get(sec.id);
    const now = Date.now(), data = new Map();
    let missing = false;
    for (const v of sec.views) {
      if (v.groupOf) continue;
      const rows = rowsOf(v);
      if (rows) data.set(v.id, prepare(sec, v, rows, now));
      else missing = true;
    }
    const views = new Map(sec.views.map(v => [v.id, v]));
    const sort = new Map(sec.views.map(v =>
      [v.id, {k: v.sort?.key ?? null, d: v.sort?.dir ?? 1}]));
    const st = {sec, views, data, missing, sort, q: '', status: 'all',
      filters: (sec.filters || []).map(() => false), view: sec.views[0].id};
    EX.set(sec.id, st);
    return st;
  }

  // Status and filters skip a view that lacks their column.
  function filtered(st, P) {
    const q = st.q.trim().toLowerCase(), sec = st.sec;
    const need = (sec.filters || []).filter((f, i) => st.filters[i] && P.col.has(f.filled))
      .map(f => P.col.get(f.filled));
    const want = st.status !== 'all' && P.si !== undefined ? st.status : null;
    return P.items.filter(it => (!q || it.text.some(t => t.includes(q))) &&
      need.every(i => filled(it.cells[i])) && (!want || it.status === want));
  }
  // Empty cells sort last in both directions; numbers compare as numbers.
  function sortBy(arr, get, so) {
    if (!so.k) return arr;
    return arr.sort((a, b) => {
      const x = get(a, so.k), y = get(b, so.k), ex = !filled(x), ey = !filled(y);
      if (ex || ey) return ex - ey;
      return so.d * (typeof x === 'number' && typeof y === 'number' ? x - y
        : collator.compare(String(x), String(y)));
    });
  }
  const DIM_LINE = (id, text) => `<p style="${DIM}" data-testid="${id}-count">${text}</p>`;
  const plural = (n, word) => n === 1 ? word.replace(/s$/, '') : word;

  function th(st, v, c) {
    const id = esc(st.sec.id), key = esc(c.key), so = st.sort.get(v.id), on = so.k === c.key;
    const w = colw[`${st.sec.id}/${v.id}`]?.[c.key];
    const width = Number.isFinite(w) && w > 0 ? ` style="width:${w}px"` : '';
    const arrow = on ? (so.d > 0 ? ' ▲' : ' ▼') : '';
    return `<th data-sort="${key}" aria-sort="${on ? (so.d > 0 ? 'ascending' : 'descending')
      : 'none'}" tabindex="0" title="Sort by ${esc(c.label)}; drag the right edge to resize"` +
      `${width} data-testid="${id}-th-${key}">${esc(c.label)}${arrow}<span class="grip" ` +
      `data-grip="${key}" aria-hidden="true" data-testid="${id}-grip-${key}"></span></th>`;
  }
  const head = (st, v) => '<table class="pl rs"><thead><tr>' +
    shown(v).map(c => th(st, v, c)).join('') + '</tr></thead><tbody>';

  function dataList(st, v) {
    const P = st.data.get(v.id), id = esc(st.sec.id), rows = filtered(st, P), n = rows.length;
    const max = v.max ?? Infinity, more = n > max ? `, first ${max} shown` : '';
    let line;
    if (v.countBy) {
      const ci = P.col.get(v.countBy), cnt = new Map();
      for (const it of rows) cnt.set(it.cells[ci], (cnt.get(it.cells[ci]) || 0) + 1);
      // As on the legacy page, the countBy line does not mention the cut.
      line = [...cnt].map(([k, c]) => `${esc(k)}: ${c}`).join(' · ');
    } else line = `${n} match${n === 1 ? '' : 'es'}${more}`;
    const get = (it, k) => it.cells[P.col.get(k)], names = st.sec.status?.names || {};
    const body = sortBy(rows.slice(), get, st.sort.get(v.id)).slice(0, max).map(it => {
      const tr = it.status ? ` class="lic-${it.status}" data-status="${it.status}"` : '';
      return `<tr${tr} data-testid="${id}-row">` + shown(v).map(c => {
        const i = P.col.get(c.key), cell = it.cells[i];
        const cls = [c.mono && 'mono', c.mark === 'filled' && filled(cell) && 'on',
          i === P.si && `d-${it.status}`].filter(Boolean).join(' ');
        const tip = i === P.si && names[it.status] ? ` title="${esc(names[it.status])}"` : '';
        return `<td${cls ? ` class="${cls}"` : ''}${tip}>${esc(cell)}</td>`;
      }).join('') + '</tr>';
    }).join('');
    return DIM_LINE(id, line) + head(st, v) + body + '</tbody></table>';
  }

  function groupList(st, v) {
    const P = st.data.get(v.groupOf), src = st.views.get(v.groupOf), id = esc(st.sec.id);
    const bi = P.col.get(v.by), groups = new Map();
    for (const it of filtered(st, P)) {
      const k = it.cells[bi];
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(it);
    }
    const soonDays = st.sec.status?.soonDays ?? 0;
    const agg = (c, key, items) => {
      if (c.agg === 'key') return key;
      if (c.agg === 'rows') return items.length;
      const i = P.col.get(c.of);
      if (c.agg === 'filled') return items.filter(it => filled(it.cells[i])).length;
      return items.filter(it => (i === P.si ? it.status
        : statusOf(it.cells[i], soonDays, Date.now())) === c.is).length;
    };
    const list = [...groups].map(([key, items]) => ({key,
      vals: Object.fromEntries(v.columns.map(c => [c.key, agg(c, key, items)]))}))
      .sort((a, b) => String(a.key).localeCompare(String(b.key)));
    sortBy(list, (g, k) => g.vals[k], st.sort.get(v.id));
    const n = list.length;
    const line = `${n} ${plural(n, v.label.toLowerCase())}; click one to list its ` +
      src.label.toLowerCase();
    const body = list.map((g, j) => `<tr class="acc" data-ex-group="${esc(g.key)}" ` +
      `data-testid="${id}-group-${j}">` + v.columns.map(c => {
        const x = g.vals[c.key];
        const cls = !x || c.agg === 'key' || c.agg === 'rows' ? ''
          : c.agg === 'filled' ? 'on' : `d-${c.is}`;
        return `<td${cls ? ` class="${cls}"` : ''}>${esc(x)}</td>`;
      }).join('') + '</tr>').join('');
    return DIM_LINE(id, esc(line)) + head(st, v) + body + '</tbody></table>';
  }

  function renderList(exId) {
    const st = EX.get(exId), box = panel.querySelector(`[data-ex-list="${CSS.escape(exId)}"]`);
    if (!st || !box) return;
    const v = st.views.get(st.view);
    box.innerHTML = v.groupOf ? groupList(st, v) : dataList(st, v);
  }

  function tileValue(st, t) {
    if (!('view' in t)) return esc(t.value);
    const v = st.views.get(t.view), P = st.data.get(v.groupOf || v.id), items = P.items;
    const i = P.col.get(t.key);
    let n;
    if (t.count === 'rows') n = v.groupOf ? new Set(items.map(it => it.cells[P.col.get(v.by)]))
      .size : items.length;
    else if (t.count === 'distinct') n = new Set(items.map(it => it.cells[i])).size;
    else if (t.count === 'filled') n = items.filter(it => filled(it.cells[i])).length;
    else n = items.filter(it => it.status === t.is).length;
    // Only row totals get digit grouping, as on the legacy page.
    return esc(t.count === 'rows' ? n.toLocaleString() : n);
  }

  RENDER.explorer = s => {
    const st = stateOf(s), id = esc(s.id);
    let h = `<h2>${esc(s.title)}</h2>`;
    if (st.missing) return h + `<p data-testid="${id}-missing">${rich(s.missing)}</p>`;
    h += `<div class="tiles" data-testid="${id}-tiles">` + s.tiles.map(t => '<div class="tile">' +
      `<b${TONES.includes(t.tone) ? ` class="d-${t.tone}"` : ''}>${tileValue(st, t)}</b>` +
      `<span>${esc(t.label)}</span></div>`).join('') + '</div>';
    h += `<div class="ptools"><input type="search" data-ex="${id}" data-ex-search ` +
      `placeholder="${esc(s.search)}" aria-label="${esc(s.search)}" value="${esc(st.q)}" ` +
      `data-testid="${id}-search">` + (s.filters || []).map((f, i) => `<label><input ` +
      `type="checkbox" data-ex="${id}" data-ex-filter="${i}" data-testid="${id}-filter-${i}"` +
      `${st.filters[i] ? ' checked' : ''}> ${esc(f.label)}</label>`).join('') + '</div>';
    if (s.status) {
      const S = s.status, names = {all: 'All', ...S.names};
      h += `<div class="chips" role="group" aria-label="${esc(S.label)} status">` +
        `<span style="${DIM};align-self:center">${esc(S.label)}:</span>` +
        STATUS_CHIPS.map(k => `<button class="chip" data-ex="${id}" data-ex-status="${k}" ` +
          `aria-pressed="${st.status === k}" data-testid="${id}-status-${k}">` +
          `${esc(names[k])}</button>`).join('') +
        '<span style="font-size:12px;color:var(--dim);align-self:center">' +
        `<span class="lic-key" style="background:var(--licx)"></span>${esc(S.legend.expired)}` +
        `<span class="lic-key" style="background:var(--lics)"></span>${esc(S.legend.soon)}` +
        '</span></div>';
    }
    h += '<div class="chips">' + s.views.map(v => `<button class="chip" data-ex="${id}" ` +
      `data-ex-view="${esc(v.id)}" aria-pressed="${st.view === v.id}" ` +
      `data-testid="${id}-view-${esc(v.id)}">${esc(v.label)}</button>`).join('') + '</div>';
    return h + `<div data-ex-list="${id}"></div><p class="src">${rich(s.note)}</p>`;
  };
  AFTER.explorer = s => { if (!EX.get(s.id)?.missing) renderList(s.id) };

  /* events, delegated from the side panel */
  const listOf = el => el.closest('[data-ex-list]')?.dataset.exList;
  function sortClick(exId, el) {
    const st = EX.get(exId), v = st.views.get(st.view), so = st.sort.get(v.id);
    const k = el.dataset.sort;
    const col = v.columns.find(c => c.key === k);
    if (so.k === k) so.d = -so.d;
    else { so.k = k; so.d = NUMERIC_AGG.includes(col?.agg) ? -1 : 1 }
    renderList(exId);
    panel.querySelector(`[data-ex-list="${CSS.escape(exId)}"] th[data-sort="${CSS.escape(k)}"]`)
      ?.focus();
  }
  let colDrag = null, noClick = {k: null, until: 0};
  panel.addEventListener('input', e => {
    const t = e.target;
    if (t.dataset.exSearch === undefined || !EX.get(t.dataset.ex)) return;
    EX.get(t.dataset.ex).q = t.value;
    renderList(t.dataset.ex);
  });
  panel.addEventListener('change', e => {
    const t = e.target;
    if (t.dataset.exFilter === undefined || !EX.get(t.dataset.ex)) return;
    EX.get(t.dataset.ex).filters[+t.dataset.exFilter] = t.checked;
    renderList(t.dataset.ex);
  });
  panel.addEventListener('click', e => {
    if (e.target.closest('.grip')) return;
    const so = e.target.closest('th[data-sort]'), exId = so && listOf(so);
    if (exId) {
      if (so.dataset.sort !== noClick.k || performance.now() >= noClick.until) sortClick(exId, so);
      return;
    }
    const b = e.target.closest('[data-ex-status], [data-ex-view]');
    const st = b ? EX.get(b.dataset.ex) : null;
    if (st) {
      if (b.dataset.exStatus) st.status = b.dataset.exStatus;
      else st.view = b.dataset.exView;
      renderPanel();
      return;
    }
    const g = e.target.closest('[data-ex-group]'), gst = g && EX.get(listOf(g));
    if (gst) {
      gst.q = g.dataset.exGroup;
      gst.view = gst.views.get(gst.view).groupOf;
      renderPanel();
    }
  });
  panel.addEventListener('keydown', e => {
    const so = e.target.closest?.('th[data-sort]'), exId = so && listOf(so);
    if (exId && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); sortClick(exId, so) }
  });
  panel.addEventListener('pointerdown', e => {
    const g = e.target.closest('.grip'), exId = g && listOf(g);
    if (!exId) return;
    e.preventDefault();
    e.stopPropagation();
    const st = EX.get(exId), cell = g.parentElement;
    colDrag = {g, th: cell, k: g.dataset.grip, x: e.clientX, w: cell.offsetWidth,
      slot: `${exId}/${st.view}`};
    g.classList.add('drag');
    g.setPointerCapture(e.pointerId);
  });
  panel.addEventListener('pointermove', e => {
    if (!colDrag) return;
    const w = Math.max(60, Math.round(colDrag.w + e.clientX - colDrag.x));
    colDrag.th.style.width = w + 'px';
    (colw[colDrag.slot] ||= Object.create(null))[colDrag.k] = w;
  });
  panel.addEventListener('pointerup', () => {
    if (!colDrag) return;
    colDrag.g.classList.remove('drag');
    noClick = {k: colDrag.k, until: performance.now() + 250};
    colDrag = null;
    saveColw();
  });
  panel.addEventListener('dblclick', e => {
    const g = e.target.closest('.grip'), exId = g && listOf(g);
    if (!exId) return;
    delete colw[`${exId}/${EX.get(exId).view}`]?.[g.dataset.grip];
    saveColw();
    renderList(exId);
  });
}
