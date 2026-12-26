'use strict';
const clock = (s, long) => new Date((s + 4 * 3600) * 1000).toISOString().replace('T', ' ').slice(long ? 5 : 11, 19);
const COLORS = { linux: '#5ca8ff', web: '#b9abff', windows: '#4ed6a0', network: '#7783a0' };
const TACTICS = ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Command and Control', 'Exfiltration', 'Impact'];
const score = (v) => h('div', { class: 'stack' }, h('span', { class: 'num', text: Math.round(v * 100) + '%' }), h('div', { class: 'meter' }, h('i', { css: { width: v * 100 + '%' } })));
const span = (a, b) => { const m = Math.round((b - a) / 60); return m < 1 ? 'under a minute' : m < 90 ? `${m} min` : `${(m / 60).toFixed(1)} h`; };
const who = (e) => [...(e.user || []), ...(e.host || [])].slice(0, 5).join(', ') + ([...(e.user || []), ...(e.host || [])].length > 5 ? '…' : '');

const stacked = (hours, first) => {
  const kinds = Object.keys(COLORS).filter((k) => hours[k]), n = hours[kinds[0]].length, W = 800, H = 150, w = W / n, max = Math.max(...Array.from({ length: n }, (_, i) => kinds.reduce((s, k) => s + hours[k][i], 0)));
  return h('svg', { viewBox: `0 0 ${W} ${H + 20}`, role: 'img', 'aria-label': 'Events per hour, by source' }, Array.from({ length: n }, (_, i) => { let y = H; return kinds.map((k) => { const t = (hours[k][i] / max) * (H - 6); y -= t; return h('rect', { x: i * w + 1, y, width: w - 2, height: t, fill: COLORS[k] }, h('title', { text: `${k}: ${hours[k][i]}` })); }); }),
    Array.from({ length: n }, (_, i) => (i % 6 ? null : h('text', { x: i * w, y: H + 15, text: clock(first + i * 3600).slice(0, 5) }))));
};
const incidentTable = (list) => table(['Priority', 'Severity', 'Incident', 'Who and where', 'Started', '#Alerts', 'Status'], list.map((i) => [score(i.score), sev(i.severity), i.title, who(i.entities), clock(i.first, true), i.alerts, i.verdict ? h('span', { class: i.verdict === 'real' ? 'critical' : 'ok', text: i.verdict === 'real' ? 'Real' : 'Harmless' }) : 'Open']), (n) => { location.hash = 'incidents/' + list[n].id; });

const overview = async () => {
  const o = await api('overview');
  return [stats([['Events read', o.events.toLocaleString()], ['Alerts', o.alerts], ['Incidents', o.incidents], ['Waiting for a verdict', o.open], ['Time to analyse', o.seconds + ' s']]),
    h('div', { class: 'grid' }, panel('Events per hour', [stacked(o.hours, o.first), h('div', { class: 'row small' }, Object.entries(COLORS).map(([k, c]) => h('span', {}, h('span', { css: { color: c }, text: '■ ' }), k[0].toUpperCase() + k.slice(1))))], { cls: 'c8' }),
      panel('Log sources', table(['File', '#Read', '#Unread'], Object.entries(o.health).map(([f, x]) => [f, x.read, x.unread])), { cls: 'c4', flush: true }),
      panel('Look at these first', incidentTable(o.top), { cls: 'c8', flush: true }),
      panel('Alerts by attack stage', o.tactics.map((t) => h('div', { class: 'stack' }, h('div', { class: 'row small' }, t.tactic, h('span', { class: 'muted', text: t.n })), h('div', { class: 'meter' }, h('i', { css: { width: (t.n / o.tactics[0].n) * 100 + '%' } })))), { cls: 'c4' }))];
};

const incidents = async (id) => {
  const list = await api('incidents');
  if (!id) return panel('Incidents, most urgent first', incidentTable(list), { flush: true });
  const i = await api('incident?id=' + id), t0 = i.first, t1 = Math.max(i.last, t0 + 60), stages = TACTICS.filter((t) => i.tactics.includes(t));
  const map = h('svg', { viewBox: `0 0 900 ${stages.length * 30 + 26}`, role: 'img', 'aria-label': 'When each attack stage happened' }, stages.map((t, y) => [h('text', { x: 0, y: y * 30 + 20, text: t }), h('line', { x1: 170, x2: 890, y1: y * 30 + 16, y2: y * 30 + 16, stroke: '#283145' }),
    i.alert_list.filter((a) => a.tactic === t).map((a) => { const x = 170 + ((a.first - t0) / (t1 - t0)) * 700, w = Math.max(9, ((a.last - a.first) / (t1 - t0)) * 700); return h('rect', { x, y: y * 30 + 8, width: Math.min(w, 890 - x), height: 16, fill: `var(--${a.severity})` }, h('title', { text: a.title })); })]), h('text', { x: 170, y: stages.length * 30 + 20, text: clock(t0) }), h('text', { x: 845, y: stages.length * 30 + 20, text: clock(t1) }));
  const note = h('input', { type: 'text', 'aria-label': 'Note', placeholder: 'What did you check?' });
  const close = (verdict) => (e) => busy(e.currentTarget, async () => { await api('verdict', { id: i.id, verdict, note: note.value }); await window.refresh(); });
  return [h('div', { class: 'row' }, h('a', { href: '#incidents', text: 'All incidents' }), h('h2', { text: i.title }), sev(i.severity), h('span', { class: 'muted', text: `${clock(i.first, true)}, lasted ${span(i.first, i.last)}` })),
    h('div', { class: 'grid' }, panel('Attack stages over time', map, { cls: 'c8' }),
      panel('Why this priority', [score(i.score), h('ul', { class: 'stack small' }, i.factors.map((f) => h('li', { css: { 'list-style': 'none' } }, h('span', { class: f.effect > 0 ? 'high' : 'ok', text: (f.effect > 0 ? '+' : '') + f.effect.toFixed(2) + '  ' }), f.name)))], { cls: 'c4' }),
      panel('Alerts', table(['Time', 'Severity', 'Rule', 'Technique', 'Why it fired', '#Events'], i.alert_list.map((a) => [clock(a.first), sev(a.severity), a.title, a.technique, a.reason, a.count])), { cls: 'c8', flush: true }),
      h('div', { class: 'c4 stack' }, panel('Involved', kv([['Accounts', (i.entities.user || []).join(', ')], ['Machines', (i.entities.host || []).join(', ')], ['From', (i.entities.src_ip || []).join(', ')], ['To', (i.entities.dst_ip || []).slice(0, 6).join(', ') + ((i.entities.dst_ip || []).length > 6 ? ` and ${i.entities.dst_ip.length - 6} more` : '')]])),
        panel('Verdict', i.verdict ? [h('p', { text: i.verdict === 'real' ? 'Closed as a real incident.' : 'Closed as harmless.' }), h('ul', { class: 'time ok small' }, i.audit.map((a) => h('li', {}, h('span', { text: a.change }))))] : [note, h('div', { class: 'row' }, h('button', { class: 'btn go', onclick: close('real'), text: 'Real incident' }), h('button', { class: 'btn', onclick: close('harmless'), text: 'Harmless' })), h('p', { class: 'small muted', text: 'Your verdict adjusts how later incidents are ranked.' })])),
      panel('Evidence from the logs', table(['Time', 'Source', 'Log line'], i.evidence.map((e) => [clock(e.ts), e.source, h('code', { text: e.raw })])), { cls: 'c12', flush: true }))];
};

const hunt = async (q) => {
  const saved = await api('hunts'), box = h('input', { type: 'search', 'aria-label': 'Search', value: q || saved[0][1], spellcheck: 'false' }), out = h('div', {});
  const run = async () => { const r = await api('search?q=' + encodeURIComponent(box.value)); out.replaceChildren(panel(`${r.total.toLocaleString()} matching events`, r.events.length ? table(['Time', 'Source', 'Host', 'User', 'From', 'Action', 'Log line'], r.events.map((e) => [clock(e.ts, true), e.source, e.host, e.user, e.src_ip, e.action, h('code', { text: e.raw })])) : h('p', { class: 'empty', text: 'No event matches. Try fewer conditions.' }), { flush: true })); };
  await run();
  return [panel('Search the logs', [h('form', { class: 'row', onsubmit: (e) => { e.preventDefault(); document.querySelector('.error')?.remove(); run().catch(fail); } }, h('div', { css: { flex: '1 1 24rem' } }, box), h('button', { class: 'btn go', text: 'Search' })), h('div', { class: 'row small' }, saved.map(([name, query]) => h('button', { class: 'btn', type: 'button', onclick: () => { box.value = query; run().catch(fail); }, text: name }))), h('p', { class: 'small muted', text: 'Fields can be combined. A star matches anything, and text in quotes searches the whole line.' })]), out];
};

const detections = async () => {
  const { rules } = await api('coverage'), detail = h('div', {}, h('p', { class: 'empty', text: 'Choose a rule to read its conditions.' }));
  const show = (n) => { const r = rules[n], shape = Object.fromEntries(Object.entries({ where: r.where, group: r.group, distinct: r.distinct, count: r.count, window: r.window, steps: r.steps }).filter(([, v]) => v !== null)); detail.replaceChildren(h('div', { class: 'stack' }, h('h3', { text: r.title }), kv([['Technique', r.technique], ['Stage', r.tactic], ['Type', r.type], ['Alerts', r.alerts]]), h('pre', { text: JSON.stringify(shape, null, 2) }))); };
  return [panel('Coverage by attack stage', h('div', { class: 'stats' }, TACTICS.map((t) => { const n = rules.filter((r) => r.tactic === t); return h('div', {}, h('div', { class: 'k', text: t }), h('div', { class: 'num', text: n.length }), h('div', { class: 'small muted', text: n.reduce((s, r) => s + r.alerts, 0) + ' alerts' })); }))),
    h('div', { class: 'grid' }, panel('Rules', table(['Severity', 'Rule', 'Type', 'Technique', '#Alerts'], rules.map((r) => [sev(r.severity), r.title, r.type.replace('_', ' '), r.technique, r.alerts]), show), { cls: 'c8', flush: true }), panel('Conditions', detail, { cls: 'c4' }))];
};

const triage = async () => {
  const t = await api('triage'), e = t.evaluation, max = Math.max(...t.weights.map((w) => Math.abs(w.weight)));
  return [e && stats([['Attacks detected', `${e.attacks_detected} of ${e.attacks_total}`, 'ok'], ['Ranking by severity', e.ranking_by_severity], ['Ranking by the model', e.ranking_by_model, 'ok'], ['Unseen test days', e.test_days], ['Incidents in the test', e.test_incidents]]),
    h('div', { class: 'grid' }, panel('What the model learned', t.weights.map((w) => h('div', { class: 'stack' }, h('div', { class: 'row small' }, h('span', { class: w.weight > 0 ? 'high' : 'ok', text: (w.weight > 0 ? '+' : '') + w.weight.toFixed(2) }), w.name), h('div', { class: 'meter' }, h('i', { css: { width: (Math.abs(w.weight) / max) * 100 + '%', background: w.weight > 0 ? 'var(--high)' : 'var(--ok)' } })))), { cls: 'c6' }),
      panel('How to read this', [h('p', { text: 'A severity belongs to a rule. It cannot tell an approved scan from an intruder. This model learns that difference from verdicts, using logistic regression with nine readable weights.' }), h('p', { text: 'The ranking number is the chance that a real incident is placed above a false alarm. 0.5 is guessing and 1 is perfect.' }), h('p', { class: 'muted', text: 'Training and testing both use simulated days, so these numbers describe this data. A real network would need its own verdicts and would score differently.' })], { cls: 'c6' }))];
};
start('Watchpost', { overview: ['Overview', overview], incidents: ['Incidents', incidents], hunt: ['Search', hunt], detections: ['Detection rules', detections], triage: ['Triage model', triage] });
