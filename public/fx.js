/* Visual effects: count-up numbers, sparklines, ring gauges, calendar heatmap, staggered reveal.
 * Plain JS, no dependencies. Everything respects prefers-reduced-motion and the active theme/locale. */
(function () {
  const reduced = () => !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);
  const loc = () => (window.I18n ? I18n.locale() : undefined);
  const easeOut = t => 1 - Math.pow(1 - t, 4);
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const T = s => (window.I18n ? I18n.t(s) : s);

  /** Animate a number in an element from 0 (or its previous value) to `to`. */
  function countUp(el, to, opts) {
    if (!el) return;
    opts = opts || {};
    to = Number(to) || 0;
    const fmt = opts.format || (n => Math.round(n).toLocaleString(loc()));
    cancelAnimationFrame(el._fxRaf);
    if (reduced() || to === 0 || !isFinite(to)) { el.textContent = fmt(to); el._fxVal = to; return; }
    const from = opts.from !== undefined ? opts.from : 0;
    const dur = opts.duration || 900;
    const t0 = performance.now();
    const step = now => {
      const p = Math.min(1, (now - t0) / dur);
      const v = from + (to - from) * easeOut(p);
      el.textContent = fmt(p === 1 ? to : v);
      if (p < 1) el._fxRaf = requestAnimationFrame(step); else el._fxVal = to;
    };
    el._fxRaf = requestAnimationFrame(step);
  }

  /** Set a numeric KPI by element id (animated). */
  function num(id, value, opts) { countUp(document.getElementById(id), value, opts); }

  /** Animate every [data-count] element under root. data-fmt="pct" renders one decimal and a percent sign. */
  function countAll(root) {
    (root || document).querySelectorAll('[data-count]').forEach(el => {
      if (el.dataset.count === '') return;
      const v = Number(el.dataset.count);
      if (!isFinite(v)) return;
      const pct = el.dataset.fmt === 'pct';
      countUp(el, v, pct ? { format: n => (n.toLocaleString(loc(), { maximumFractionDigits: 1, minimumFractionDigits: 1 }) + '%') } : undefined);
    });
  }

  /** Small area sparkline appended to a card. values: array of numbers. */
  function spark(card, values, opts) {
    if (!card) return;
    opts = opts || {};
    let box = card.querySelector(':scope > .spark');
    if (!box) { box = document.createElement('div'); box.className = 'spark'; card.appendChild(box); }
    const v = (values || []).map(n => Number(n) || 0);
    if (v.length < 2) { box.innerHTML = ''; return; }
    const W = 100, H = 28, P = 2;
    const max = Math.max(...v), min = Math.min(...v), span = max - min || 1;
    const pts = v.map((n, i) => [P + (i * (W - 2 * P)) / (v.length - 1), H - P - ((n - min) / span) * (H - 2 * P)]);
    const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(2) + ' ' + p[1].toFixed(2)).join(' ');
    const area = line + ` L${pts[pts.length - 1][0].toFixed(2)} ${H} L${pts[0][0].toFixed(2)} ${H} Z`;
    const last = pts[pts.length - 1];
    const gid = 'sg' + Math.random().toString(36).slice(2, 8);
    box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${opts.color || 'var(--series-1)'}" stop-opacity=".28"/><stop offset="1" stop-color="${opts.color || 'var(--series-1)'}" stop-opacity="0"/></linearGradient></defs>
      <path d="${area}" fill="url(#${gid})"/>
      <path class="line" d="${line}" pathLength="1" fill="none" stroke="${opts.color || 'var(--series-1)'}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
    </svg><span class="spark-dot" style="left:${(last[0] / W) * 100}%;top:${(last[1] / H) * 100}%;background:${opts.color || 'var(--series-1)'}"></span>`;
    box.title = `${v.length} ${T('days')}: min ${min.toLocaleString(loc())}, max ${max.toLocaleString(loc())}`;
  }

  /** Ring gauge as an HTML string. pct 0-100 (null = empty). Animated by CSS once inserted (call FX.arm). */
  function ring(pct, color, label, o) {
    o = o || {};
    const R = 22, C = 2 * Math.PI * R;
    const p = pct === null || pct === undefined ? 0 : Math.max(0, Math.min(100, pct));
    return `<svg class="ring" viewBox="0 0 56 56" role="img" aria-label="${esc(label || '')}">
      <circle cx="28" cy="28" r="${R}" fill="none" stroke="var(--grid)" stroke-width="6"/>
      <circle class="ring-fg" cx="28" cy="28" r="${R}" fill="none" stroke="${color}" stroke-width="6" stroke-linecap="round"
        stroke-dasharray="${C.toFixed(2)}" stroke-dashoffset="${C.toFixed(2)}" data-offset="${(C * (1 - p / 100)).toFixed(2)}" transform="rotate(-90 28 28)"/>
      <text x="28" y="${o.over ? 31 : 32}" text-anchor="middle" font-size="${o.over ? 11 : 12}" font-weight="700" fill="${o.over ? color : 'var(--text)'}">${pct === null || pct === undefined ? '–' : (o.over ? '>100%' : Math.round(p) + '%')}</text>
    </svg>`;
  }

  /** Start ring animations and the staggered card reveal under root. */
  function arm(root) {
    root = root || document;
    const rings = root.querySelectorAll('.ring-fg[data-offset]');
    requestAnimationFrame(() => requestAnimationFrame(() => rings.forEach(c => { c.setAttribute('stroke-dashoffset', c.dataset.offset); })));
    root.querySelectorAll('.reveal-group').forEach(g => [...g.children].forEach((c, i) => { c.style.setProperty('--i', Math.min(i, 12)); c.classList.add('reveal'); }));
  }

  /** Calendar heatmap. days: [{date:'YYYY-MM-DD', value:number}] in order. Monday-first columns of weeks. */
  function heatmap(host, days, opts) {
    if (!host) return;
    opts = opts || {};
    const L = loc();
    if (!days || !days.length) { host.innerHTML = ''; return; }
    const max = Math.max(1, ...days.map(d => d.value));
    const level = v => (v <= 0 ? 0 : Math.min(4, Math.ceil((4 * v) / max)));
    const dow = s => (new Date(s + 'T00:00:00Z').getUTCDay() + 6) % 7; // Monday = 0
    const lead = dow(days[0].date);
    const cells = Array(lead).fill(null).concat(days);
    const weeks = [];
    for (let i = 0; i < cells.length; i += 7) weeks.push(cells.slice(i, i + 7));
    const dayName = i => new Intl.DateTimeFormat(L, { weekday: 'short', timeZone: 'UTC' }).format(new Date(Date.UTC(2024, 0, 1 + i)));
    const dateFmt = new Intl.DateTimeFormat(L, { month: 'short', day: 'numeric', timeZone: 'UTC' });
    let html = '<div class="hm-wrap"><div class="hm-days" aria-hidden="true">' + [0, 2, 4, 6].map(i => `<span style="grid-row:${i + 1}">${esc(dayName(i))}</span>`).join('') + '</div><div class="hm-grid" role="img" aria-label="' + esc(opts.label || '') + '">';
    weeks.forEach(w => {
      html += '<div class="hm-col">';
      for (let r = 0; r < 7; r++) {
        const c = w[r];
        if (!c) { html += '<span class="hm-cell hm-empty"></span>'; continue; }
        const tip = `${dateFmt.format(new Date(c.date + 'T00:00:00Z'))}: ${Number(c.value).toLocaleString(L)}${opts.unit ? ' ' + opts.unit : ''}`;
        html += `<span class="hm-cell hm-l${level(c.value)}" title="${esc(tip)}" data-no-i18n></span>`;
      }
      html += '</div>';
    });
    html += `</div></div><div class="hm-legend"><span>${esc(T('Less'))}</span>${[0, 1, 2, 3, 4].map(l => `<i class="hm-cell hm-l${l}"></i>`).join('')}<span>${esc(T('More'))}</span></div>`;
    host.innerHTML = html;
  }

  /** Chart.js animation options (disabled for reduced motion). */
  function chartAnimation() {
    return reduced() ? { duration: 0 } : { duration: 900, easing: 'easeOutQuart' };
  }

  window.FX = { countUp, num, countAll, spark, ring, arm, heatmap, chartAnimation, reduced };
})();
