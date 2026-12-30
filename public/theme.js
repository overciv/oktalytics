// Loaded in <head> before first paint to avoid a theme flash. Modes: 'auto' (follow OS), 'light', 'dark'.
(function () {
  const KEY = 'okt.theme';
  const root = document.documentElement;
  try { const q = new URLSearchParams(location.search).get('theme'); if (q === 'light' || q === 'dark' || q === 'auto') localStorage.setItem(KEY, q); } catch (e) { /* ignore */ }
  const get = () => { try { return localStorage.getItem(KEY) || 'auto'; } catch (e) { return 'auto'; } };
  const apply = m => { if (m === 'auto') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', m); };
  apply(get());
  const mq = window.matchMedia ? matchMedia('(prefers-color-scheme: dark)') : null;
  const effective = () => { const m = get(); return m === 'auto' ? (mq && mq.matches ? 'dark' : 'light') : m; };
  const notify = () => window.dispatchEvent(new Event('themechange'));
  window.Theme = {
    mode: get,
    effective,
    set(m) { try { localStorage.setItem(KEY, m); } catch (e) { /* private mode */ } apply(m); notify(); },
    cycle() { const o = ['auto', 'light', 'dark']; this.set(o[(o.indexOf(get()) + 1) % 3]); },
  };
  if (mq && mq.addEventListener) mq.addEventListener('change', () => { if (get() === 'auto') notify(); });
})();
