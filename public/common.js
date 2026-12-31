// Shared helpers for all pages (no framework, no build step).
// Pages must load theme.js (in <head>) and i18n.js before this file.
(function () {
  const NAV = [
    ['/dashboard', 'Authentication'],
    ['/skus', 'SKU usage'],
    ['/entitlements', 'Entitlements'],
  ];
  const FLAGS = { en: '🇬🇧', it: '🇮🇹', es: '🇪🇸', fr: '🇫🇷', de: '🇩🇪' };
  const ICON = { auto: '◐', light: '☀', dark: '☾' };
  const loc = () => (window.I18n ? I18n.locale() : 'en-US');
  const T = (s, v) => (window.I18n ? I18n.t(s, v) : s);

  window.esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  window.fmt = n => (n === null || n === undefined || Number.isNaN(n)) ? '—' : Math.round(n).toLocaleString(loc());
  window.fmtPct = n => (n === null || n === undefined) ? '—' : (n < 10 ? n.toFixed(1) : Math.round(n)) + '%';
  window.T = T;

  window.api = async function (path, opts) {
    const r = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...opts });
    if (r.status === 401) { location.href = '/login'; throw new Error('Not authenticated'); }
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || ('HTTP ' + r.status));
    return body;
  };

  window.toast = function (msg) {
    let t = document.getElementById('toast');
    if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; t.setAttribute('role', 'status'); document.body.appendChild(t); }
    t.textContent = msg; t.style.display = 'block';
    clearTimeout(t._h); t._h = setTimeout(() => { t.style.display = 'none'; }, 3500);
  };

  /** Theme + language controls; also used by dashboard.html. Returns an element. */
  window.controlsEl = function () {
    const wrap = document.createElement('div');
    wrap.className = 'ctrl';
    wrap.innerHTML = '<div class="lang-pick"><button class="icon-btn lang-btn" type="button" aria-haspopup="listbox" aria-expanded="false"></button><ul class="lang-menu" role="listbox" hidden></ul></div><button class="icon-btn theme-btn" type="button"></button>';
    const lb = wrap.querySelector('.lang-btn'), menu = wrap.querySelector('.lang-menu');
    const paintLang = () => {
      lb.innerHTML = `<span class="flag" aria-hidden="true">${FLAGS[I18n.lang()]}</span><span class="lang-code" data-no-i18n>${I18n.lang().toUpperCase()}</span><span class="caret" aria-hidden="true">▾</span>`;
      lb.title = T('Language');
      menu.innerHTML = Object.entries(I18n.langs).map(([k, v]) => `<li role="option" data-lang="${k}" aria-selected="${k === I18n.lang()}" class="${k === I18n.lang() ? 'sel' : ''}" tabindex="0"><span class="flag">${FLAGS[k]}</span><span data-no-i18n>${esc(v)}</span></li>`).join('');
    };
    const close = () => { menu.hidden = true; lb.setAttribute('aria-expanded', 'false'); };
    lb.onclick = e => { e.stopPropagation(); menu.hidden = !menu.hidden; lb.setAttribute('aria-expanded', String(!menu.hidden)); };
    menu.onclick = e => { const li = e.target.closest('li'); if (li) { I18n.set(li.dataset.lang); close(); } };
    menu.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { const li = e.target.closest('li'); if (li) { e.preventDefault(); I18n.set(li.dataset.lang); close(); } } if (e.key === 'Escape') close(); };
    document.addEventListener('click', close);
    window.addEventListener('langchange', paintLang);
    paintLang();
    const btn = wrap.querySelector('.theme-btn');
    const paint = () => { const m = Theme.mode(); btn.innerHTML = `<span aria-hidden="true">${ICON[m]}</span><span data-no-i18n>${esc(T('Theme: ' + m))}</span>`; btn.title = T('Theme: ' + m); };
    btn.onclick = () => Theme.cycle();
    window.addEventListener('themechange', paint);
    window.addEventListener('langchange', paint);
    paint();
    return wrap;
  };

  window.renderHeader = async function (active) {
    const el = document.getElementById('header');
    window.addEventListener('langchange', () => { const g = document.querySelector('.gear'); if (g) { g.title = T('Settings'); g.setAttribute('aria-label', T('Settings')); } });
    el.className = 'header';
    el.innerHTML = '<div class="header-content"><span class="header-title">Oktalytics</span><nav class="nav" aria-label="Main">' +
      NAV.map(([h, l]) => `<a href="${h}" class="${h === active ? 'active' : ''}" ${h === active ? 'aria-current="page"' : ''}>${l}</a>`).join('') +
      '</nav><div class="user" id="who"></div></div>';
    const who = document.getElementById('who');
    const gear = document.createElement('a');
    gear.href = '/settings'; gear.className = 'icon-btn gear' + (active === '/settings' ? ' active' : '');
    gear.setAttribute('aria-label', T('Settings')); gear.title = T('Settings'); gear.innerHTML = '<span aria-hidden="true">⚙</span>';
    who.appendChild(gear);
    who.appendChild(controlsEl());
    try {
      const u = await api('/api/userinfo');
      window.currentUser = u;
      const span = document.createElement('span');
      span.innerHTML = `${esc(u.name || u.email || '')} · <span>${u.isAdmin ? 'admin' : 'read-only'}</span>`;
      who.appendChild(span);
      if (u.authMode !== 'demo') { const b = document.createElement('button'); b.className = 'secondary'; b.textContent = 'Logout'; b.onclick = () => { location.href = '/logout'; }; who.appendChild(b); }
    } catch (e) { /* redirected */ }
  };

  window.alertsHtml = function (alerts) {
    const tag = { info: 'Note', warning: 'Warning', critical: 'Alert' };
    return (alerts || []).map(a => `<div class="banner ${a.level}" role="${a.level === 'critical' ? 'alert' : 'note'}"><span class="tag">${tag[a.level] || ''}</span><span data-no-i18n>${esc(window.I18n ? I18n.alert(a) : a.message)}</span></div>`).join('');
  };

  /** Tab bar. tabs: [[id,label]]; panels are elements with id "tab-<id>". Remembers selection per page in the URL hash. */
  window.initTabs = function (barId, tabs, onChange) {
    const bar = document.getElementById(barId);
    const start = (location.hash || '').slice(1);
    let cur = tabs.some(t => t[0] === start) ? start : tabs[0][0];
    bar.className = 'tabs'; bar.setAttribute('role', 'tablist');
    bar.innerHTML = tabs.map(([id, l]) => `<button type="button" class="tab" role="tab" data-id="${id}">${l}</button>`).join('');
    const show = id => {
      cur = id; history.replaceState(null, '', '#' + id);
      bar.querySelectorAll('.tab').forEach(b => { const on = b.dataset.id === id; b.classList.toggle('active', on); b.setAttribute('aria-selected', on); });
      tabs.forEach(([t]) => { const p = document.getElementById('tab-' + t); if (p) p.hidden = t !== id; });
      if (onChange) onChange(id);
    };
    bar.onclick = e => { const b = e.target.closest('.tab'); if (b) show(b.dataset.id); };
    bar.onkeydown = e => {
      const i = tabs.findIndex(t => t[0] === cur);
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') { const n = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length][0]; show(n); bar.querySelector(`[data-id="${n}"]`).focus(); }
    };
    show(cur);
    return show;
  };

  /** Chart.js colours that follow the active theme. */
  window.chartTheme = function () {
    const css = k => getComputedStyle(document.documentElement).getPropertyValue(k).trim();
    return { ok: css('--ok'), warn: css('--warn'), grid: css('--grid'), text: css('--text-2'), surface: css('--surface'), s1: css('--series-1'), s2: css('--series-2'), s3: css('--series-3'), bad: css('--bad') };
  };
})();
