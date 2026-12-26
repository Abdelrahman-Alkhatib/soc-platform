/* Shared interface helpers. Text always goes in as text, never as HTML, because logs and files can contain markup. */
'use strict';
const h = (tag, props = {}, ...kids) => {
  const svg = ['svg', 'g', 'path', 'line', 'rect', 'circle', 'text', 'polyline', 'title'].includes(tag);
  const node = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) node.addEventListener(k.slice(2), v); else if (k === 'text') node.textContent = v; else if (k === 'css') Object.entries(v).forEach(([p, x]) => node.style.setProperty(p, x)); else node.setAttribute(k, v === true ? '' : v);
  }
  node.append(...kids.flat(9).filter((x) => x !== null && x !== undefined && x !== false));
  return node;
};
const DEMO = window.DEMO_DATA || null;
const key = (path, body) => path + (body ? ' ' + JSON.stringify(body) : '');
/* The portfolio copy has no server. It answers from results the real application recorded. */
const api = async (path, body) => {
  if (DEMO) { const hit = DEMO[key(path, body)]; if (hit === undefined) throw new Error('This copy shows recorded results. Run the application on your computer to do this.'); return structuredClone(hit); }
  const r = await fetch('/api/' + path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Local-App': '1' }, body: JSON.stringify(body) } : {});
  const v = await r.json(); if (!r.ok) throw new Error(v.error || 'The request failed.'); return v;
};
const sev = (s) => h('span', { class: 'tag ' + s, text: s[0].toUpperCase() + s.slice(1) });
const panel = (title, body, { extra, cls = '', flush } = {}) => h('section', { class: 'panel ' + cls }, h('header', {}, h('h2', { text: title }), extra), h('div', { class: flush ? 'flush' : 'body', tabindex: flush ? 0 : null, role: flush ? 'group' : null, 'aria-label': flush ? title : null }, body));
const stats = (pairs) => h('div', { class: 'stats' }, pairs.map(([k, v, c]) => h('div', {}, h('div', { class: 'k', text: k }), h('div', { class: 'num ' + (c || ''), text: v }))));
const table = (heads, rows, onpick) => h('table', {}, h('thead', {}, h('tr', {}, heads.map((x) => h('th', { class: x.startsWith('#') ? 'n' : null, scope: 'col', text: x.replace('#', '') })))),
  h('tbody', {}, rows.map((cells, i) => { const go = onpick && ((e) => { const tr = e.currentTarget; tr.parentNode.querySelectorAll('[aria-selected]').forEach((x) => x.setAttribute('aria-selected', 'false')); tr.setAttribute('aria-selected', 'true'); onpick(i); });
    return h('tr', onpick ? { class: 'pick', tabindex: 0, 'aria-selected': 'false', onclick: go, onkeydown: (e) => { if (e.key === 'Enter') go(e); } } : {}, cells.map((c, j) => h('td', { class: heads[j].startsWith('#') ? 'n' : null }, c === null || c === undefined ? '' : c instanceof Node || Array.isArray(c) ? c : String(c)))); })));
const kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter(([, v]) => v !== '' && v !== null && v !== undefined).map(([k, v]) => [h('dt', { text: k }), h('dd', {}, v instanceof Node || Array.isArray(v) ? v : String(v))]));
const bars = (values, { height = 120, colors, labels = [], name = 'Chart' } = {}) => { const W = 800, max = Math.max(1, ...values), w = W / values.length; return h('svg', { viewBox: `0 0 ${W} ${height + 20}`, role: 'img', 'aria-label': name }, values.map((v, i) => h('rect', { x: i * w + 1, width: Math.max(1, w - 2), y: height - (v / max) * (height - 6), height: (v / max) * (height - 6), fill: (colors && colors[i]) || '#5ca8ff' }, h('title', { text: `${labels[i] ?? i}: ${v}` }))), labels.map((l, i) => (i % Math.ceil(labels.length / 8) ? null : h('text', { x: i * w + 1, y: height + 15, text: l })))); };
const busy = async (btn, work) => { const was = btn.textContent; btn.disabled = true; btn.textContent = 'Working…'; try { return await work(); } catch (e) { fail(e); } finally { btn.disabled = false; btn.textContent = was; } };
const fail = (e) => { document.querySelector('.error')?.remove(); document.querySelector('main').prepend(h('p', { class: 'error', role: 'alert', text: e.message })); };
/* start('Name', { overview: ['Overview', view], ... }) builds the header and shows the view named in the address */
const start = (name, views, note) => {
  const main = h('main', { id: 'main' }), nav = h('nav', { 'aria-label': 'Views' }, Object.entries(views).map(([id, [label]]) => h('a', { href: '#' + id, text: label })));
  document.body.append(h('header', { class: 'bar' }, h('h1', { text: name }), nav, h('span', { class: 'note', text: DEMO ? 'Recorded results, fictional data' : note || 'Running on this computer, fictional data' })), main);
  const show = async () => { const [id, ...rest] = location.hash.slice(1).split('/'), view = views[id] ? id : Object.keys(views)[0]; nav.querySelectorAll('a').forEach((a) => { if (a.hash === '#' + view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }); try { const got = await views[view][1](decodeURIComponent(rest.join('/'))); main.replaceChildren(...[got].flat()); } catch (e) { main.replaceChildren(); fail(e); } document.body.dataset.ready = view; };
  addEventListener('hashchange', () => { delete document.body.dataset.ready; scrollTo(0, 0); show(); }); window.refresh = show; show();
};
