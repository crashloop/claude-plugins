/* ---------- figure sections: tiles, columns, bars, stackbar, meters ---------- */
// Inlined after page.js: it registers into RENDER and uses esc, rich and color from there.
// Charts draw in a viewBox CHART_W units wide and scale to the panel width.
const CHART_W = 360, MUTED = 'var(--nogo)', TONES = ['ok', 'soon', 'expired'];
// Kept as v / max * size, the legacy page's order of operations, so pixels match it.
const scaled = (v, max, size) => max > 0 ? v / max * size : 0;
const sum = values => values.reduce((a, v) => a + v, 0);
const sectionId = (s, tab) => `${s.type}-${tab.sections.indexOf(s)}`;
const chartSvg = (s, tab, viewBox, body) => `<h3>${esc(s.title)}</h3><svg viewBox="${viewBox}" ` +
  `role="img" aria-label="${esc(s.aria)}" style="width:100%" ` +
  `data-testid="chart-${sectionId(s, tab)}">${body}</svg>`;
const swatch = c => `<span class="sw" style="background:${c};border-color:${c}"></span>`;

RENDER.tiles = (s, {tab}) => `<div class="tiles" data-testid="${sectionId(s, tab)}">` +
  s.items.map(t => `<div class="tile"><b${TONES.includes(t.tone) ? ` class="d-${t.tone}"` : ''}>` +
    `${esc(t.value)}</b><span>${esc(t.label)}</span></div>`).join('') + '</div>';

// One column per datum; its values stack with the last series at the bottom.
RENDER.columns = (s, {tab}) => {
  const H = s.height ?? 150, every = s.tickEvery ?? 1, gap = s.gap ?? 6;
  const [top, bottom] = s.pad ?? [s.valueLabels ? 14 : 6, 18];
  const max = s.max ?? Math.max(0, ...s.data.map(d => sum(d.values)));
  const bw = CHART_W / s.data.length, rx = s.series.length > 1 ? '' : ' rx="3"';
  const cw = Math.max(0, bw - gap);
  let body = '';
  s.data.forEach((d, i) => {
    const x = i * bw + gap / 2, mid = i * bw + bw / 2, rects = [];
    let below = 0;
    for (let k = d.values.length - 1; k >= 0; k--) {
      const h = scaled(d.values[k], max, H), series = s.series[k] || {};
      const tip = d.tip ?? (s.series.length > 1 ? `${d.x} ${series.label}: ${d.values[k]}`
        : `${d.x}: ${d.values[k]}`);
      rects[k] = `<rect x="${x}" y="${H - below - h}" width="${cw}" height="${h}"${rx} ` +
        `fill="${d.muted ? MUTED : color(series.color)}"><title>${esc(tip)}</title></rect>`;
      below += h;
    }
    body += rects.join('');
    if (s.valueLabels) {
      body += `<text x="${mid}" y="${H - below - 4}" font-size="10" fill="var(--ink2)" ` +
        `text-anchor="middle">${esc(sum(d.values))}</text>`;
    }
    if (i % every === 0) {
      body += `<text x="${mid}" y="${H + 14}" font-size="9.5" fill="var(--dim)" ` +
        `text-anchor="middle">${esc(d.x)}</text>`;
    }
  });
  const legend = s.legend
    ? RENDER.legend({items: s.series.map(x => ({label: x.label, color: x.color}))}) : '';
  return chartSvg(s, tab, `0 ${-top} ${CHART_W} ${top + H + bottom}`, body) + legend;
};

// Labels sit in the first BAR_X units; a full bar is BAR_W long.
const BAR_X = 90, BAR_W = 230;
RENDER.bars = (s, {tab}) => {
  const max = s.max ?? Math.max(0, ...s.data.map(d => d.value));
  const body = s.data.map((d, i) => {
    const w = scaled(d.value, max, BAR_W), y = i * 20;
    return `<text x="0" y="${y + 13}" font-size="11" fill="var(--ink2)">${esc(d.label)}</text>` +
      `<rect x="${BAR_X}" y="${y + 3}" width="${w}" height="13" rx="3" ` +
      `fill="${color(d.color ?? s.color)}"><title>${esc(d.label)}: ${esc(d.value)}</title></rect>` +
      `<text x="${BAR_X + 6 + w}" y="${y + 13}" font-size="11" fill="var(--dim)">` +
      `${esc(d.value)}</text>`;
  }).join('');
  return chartSvg(s, tab, `0 0 ${CHART_W} ${s.data.length * 20}`, body);
};

RENDER.stackbar = (s, {tab}) => {
  const total = sum(s.parts.map(p => p.value));
  let x = 0, body = '';
  for (const p of s.parts) {
    const w = scaled(p.value, total, CHART_W);
    body += `<rect x="${x}" y="4" width="${w}" height="22" fill="${color(p.color)}">` +
      `<title>${esc(p.label)}: ${esc(p.value)}</title></rect>`;
    x += w;
  }
  return chartSvg(s, tab, `0 0 ${CHART_W} 30`, body) + '<div class="legend" ' +
    'style="margin-top:6px">' + s.parts.map(p => swatch(color(p.color)) +
    `<span>${esc(p.label)}: ${esc(p.value)}</span>`).join('') + '</div>';
};

RENDER.meters = (s, {tab}) => s.items.map((m, i) => `<div style="margin:8px 0" ` +
  `data-testid="chart-${sectionId(s, tab)}-${i}"><div style="display:flex;` +
  `justify-content:space-between;font-size:12.5px"><span>${esc(m.label)}</span>` +
  `<b>${esc(m.percent)}%</b></div><div class="bar"><i style="width:${+m.percent}%;` +
  `background:${color(m.color)}"></i></div><div style="font-size:12px;color:var(--dim)">` +
  `${rich(m.note)}</div></div>`).join('');
