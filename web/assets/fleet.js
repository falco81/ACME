/* fleet.js - Settings → Agent fleet (1.0.138, docs/agent-fleet.md): every target agent at once.

   A hero (the fleet's health as a ring, what needs a look, the versions as a chart), then five
   views: Groups (cards: health ring, members, the template and its drift, the versions, actions on
   all of them), Agents (each one, chosen for actions on many: ask now, update, compare with the
   template, a template, a group), Templates (built-in and the administrators' own policy
   templates - opened in the policy builder), Updates (the versions and an update in rings: the
   canary ring first, the rest after a wait when it is healthy) and Not managed (the certificates
   discovery found on the servers that acme does not manage, by risk - each taken over with a
   preview of what happens).

   Drawn with the page's own pieces (core.js: el, modal, cmdButton, explain, toast, liveFill) and
   the API of fleet.py (GET /api/fleet ...), asked through certs.js (window.ACME_CERTS.api). */
(function () {
'use strict';

var ROLE = (typeof ME === 'object' && ME && ME.role) || 'readonly';
var FULL = ROLE === 'fulladmin';
var MANAGE = FULL || ROLE === 'certadmin';
var V = {d: null, tab: 'groups', sel: {}, q: '', ticket: 0, um: null, timer: null, plan: null};
var TABS = [['groups', 'Groups', 'people'], ['agents', 'Agents', 'terminal'], ['templates', 'Templates', 'shield'],
  ['updates', 'Updates', 'up'], ['unmanaged', 'Not managed', 'search']];
try { var t0 = localStorage.getItem('acme.fleet.tab'); if (t0 && TABS.some(function (t) { return t[0] === t0; })) V.tab = t0; } catch (e) { /* none kept */ }

function ask(path, body, wait) {
  var c = window.ACME_CERTS && window.ACME_CERTS.api;
  if (typeof c !== 'function') return Promise.reject(new Error('the page is not ready'));
  return c(path, body, wait);
}
function arr(v) { return Array.isArray(v) ? v : []; }
function data(kind, cls, text) { return noI18n(el(kind, cls, text)); }
function tr(w) { return typeof i18nText === 'function' ? (i18nText(w) || w) : w; }
function icon(key, size, cls) {
  var s = noI18n(el('span', 'fl-ic' + (cls ? ' ' + cls : '')));
  s.innerHTML = iconMarkup(key, size || 16);
  return s;
}
function initials(name) {
  var w = String(name || '?').replace(/[^A-Za-z0-9 .\-_]/g, '').split(/[\s.\-_]+/).filter(Boolean);
  return ((w[0] || '?')[0] + (w.length > 1 ? w[1][0] : (w[0] || '')[1] || '')).toUpperCase();
}
function hue(name) {
  var h = 0;
  String(name || '').split('').forEach(function (c) { h = (h * 31 + c.charCodeAt(0)) % 360; });
  return h;
}
function avatar(name, cls) {
  var a = data('span', 'fl-av' + (cls ? ' ' + cls : ''), initials(name));
  a.style.setProperty('--h', String(hue(name)));
  a.title = String(name || '');
  return a;
}
function agentsOf(ids) {
  var by = {};
  arr(V.d && V.d.agents).forEach(function (a) { by[a.id] = a; });
  return arr(ids).map(function (i) { return by[i]; }).filter(Boolean);
}
function agentById(id) { return agentsOf([id])[0]; }
function groupById(id) { return arr(V.d && V.d.groups).filter(function (g) { return g.id === id; })[0]; }
function tplByRef(ref) { return arr(V.d && V.d.templates).filter(function (t) { return t.ref === ref; })[0]; }
function kindWords(k) { return k === 'windows' ? 'Windows' : (k === 'kubernetes' ? 'Kubernetes' : (k === 'homeassistant' ? 'Home Assistant' : 'Linux')); }
function kindIcon(k) { return k === 'windows' ? 'windows' : (k === 'kubernetes' ? 'gear' : 'terminal'); }
function healthWords(h) {
  return {ok: 'healthy', warn: 'to look at', bad: 'in trouble', idle: 'not joined yet'}[h] || h;
}
var STATE_WORDS = {answers: ['answers', 'ok'], quiet: ['not heard from', 'bad'], refused: ['refused', 'bad'],
  joining: ['joining', 'warn'], 'new': ['not joined', 'dim'], off: ['switched off', 'dim']};
function statePill(a) {
  if (window.ACME_AGENTS && window.ACME_AGENTS.statePill) return window.ACME_AGENTS.statePill(a);
  var m = STATE_WORDS[a.state] || [a.state || '–', 'dim'];
  return el('span', 'tag ' + m[1], m[0]);
}
function riskWords(r) {
  return {expired: 'expired', critical: 'ends this week', high: 'ends within 30 days', medium: 'ends within 60 days',
    'self-signed': 'self-signed', low: 'fine for now', unknown: 'no end known'}[r] || r;
}
function riskTone(r) {
  return {expired: 'bad', critical: 'bad', high: 'warn', medium: 'warn', 'self-signed': 'violet', low: 'ok', unknown: 'dim'}[r] || 'dim';
}
/** A number and its word as one text (the page's language makes them agree: "{0} agents"). */
function cnt(n, one, many) { return n + ' ' + (Number(n) === 1 ? one : many); }

/* ---- the rings and the chart ---------------------------------------------------------------- */
var SVGNS = 'http://www.w3.org/2000/svg';
function svg(kind, attrs) {
  var n = document.createElementNS(SVGNS, kind);
  Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
  return n;
}
/** The health as a ring: ok, warn, bad, idle - each its arc, the number of agents inside. */
function ring(h, size, label) {
  h = h || {};
  var total = (h.ok || 0) + (h.warn || 0) + (h.bad || 0) + (h.idle || 0);
  var box = el('div', 'fl-ring' + (size < 80 ? ' small' : ''));
  box.style.width = box.style.height = size + 'px';
  var r = 15.915, s = svg('svg', {viewBox: '0 0 36 36', 'aria-hidden': 'true', focusable: 'false'});
  s.appendChild(svg('circle', {cx: 18, cy: 18, r: r, 'class': 'fl-ring-bg'}));
  var at = 0;
  ['ok', 'warn', 'bad', 'idle'].forEach(function (k) {
    var n = h[k] || 0;
    if (!n || !total) return;
    var p = n / total * 100, gap = total > 1 && p < 100 ? 1.2 : 0;
    s.appendChild(svg('circle', {cx: 18, cy: 18, r: r, 'class': 'fl-ring-a ' + k,
      'stroke-dasharray': Math.max(p - gap, 0.6) + ' ' + (100 - Math.max(p - gap, 0.6)), 'stroke-dashoffset': String(25 - at)}));
    at += p;
  });
  box.appendChild(s);
  var mid = el('div', 'fl-ring-mid');
  mid.appendChild(data('b', '', String(total)));
  if (label) mid.appendChild(el('span', '', label));
  box.appendChild(mid);
  box.setAttribute('role', 'img');
  box.setAttribute('aria-label', [['ok', 'healthy'], ['warn', 'to look at'], ['bad', 'in trouble'], ['idle', 'not joined yet']]
    .map(function (x) { return (h[x[0]] || 0) + ' ' + tr(x[1]); }).join(', '));
  return box;
}
function legend(h) {
  var l = el('div', 'fl-legend');
  ['ok', 'warn', 'bad', 'idle'].forEach(function (k) {
    var i = el('span', 'fl-leg ' + k + ((h || {})[k] ? '' : ' zero'));
    i.appendChild(noI18n(el('span', 'fl-dot ' + k)));
    i.appendChild(data('b', '', String((h || {})[k] || 0)));
    i.appendChild(el('span', '', healthWords(k)));
    l.appendChild(i);
  });
  return l;
}
/** The versions (1.0.217, made clearer): how many agents run what acme offers, said at once
    with a mark; the share of each version only when there is more than one; under each version
    its agents by name (Updates). */
function versionChart(versions, offered, compact) {
  var c = el('div', 'fl-vchart' + (compact ? ' compact' : ''));
  var vs = arr(versions);
  if (!vs.length) { c.appendChild(el('p', 'muted small', 'No agent has said its version yet.')); return c; }
  var total = vs.reduce(function (n, v) { return n + v.count; }, 0);
  var cur = vs.reduce(function (n, v) { return n + (v.current ? v.count : 0); }, 0);
  var all = cur === total;
  var sum = el('div', 'fl-vsum ' + (all ? 'ok' : 'warn'));
  var si = el('span', 'fl-vsum-ic');
  si.appendChild(icon(all ? 'check' : 'up', 16));
  sum.appendChild(si);
  var sw = el('div', 'fl-vsum-w');
  var sb = el('div', 'fl-vsum-n');
  sb.appendChild(data('b', '', cur + ' / ' + total));
  sb.appendChild(el('span', '', all ? 'up to date' : 'on the newest'));
  sw.appendChild(sb);
  sw.appendChild(el('span', 'muted small', all ? 'Every agent runs the version acme offers.'
    : tr('{0} agents run an older version - Update, or a rollout in rings.').replace('{0}', total - cur)));
  sum.appendChild(sw);
  c.appendChild(sum);
  if (vs.length > 1) {
    /* the whole as one bar - only when there is something to compare */
    var stack = el('div', 'fl-vstack');
    vs.forEach(function (v) {
      var seg = noI18n(el('span', 'fl-vseg ' + (v.current ? 'cur' : 'old')));
      seg.style.flexGrow = String(v.count);
      seg.title = v.version + ': ' + v.count;
      stack.appendChild(seg);
    });
    c.appendChild(stack);
  }
  if (compact && all && vs.length === 1) return c;
  var list = el('div', 'fl-vlist');
  vs.slice(0, compact ? 3 : 50).forEach(function (v) {
    var row = el('div', 'fl-vrow ' + (v.current ? 'cur' : 'old'));
    var top = el('div', 'fl-vrow-h');
    top.appendChild(noI18n(el('span', 'fl-vdot')));
    top.appendChild(data('span', 'mono fl-vver', v.version));
    top.appendChild(el('span', 'tag ' + (v.current ? 'ok' : 'warn'), v.current ? (v.version === offered ? 'offered' : 'newer') : 'older'));
    var n = el('span', 'fl-vn');
    n.appendChild(data('b', '', String(v.count)));
    n.appendChild(el('span', '', v.count === 1 ? 'agent' : 'agents'));
    if (vs.length > 1 && total) n.appendChild(data('span', 'muted', '· ' + Math.round(v.count / total * 100) + ' %'));
    top.appendChild(n);
    row.appendChild(top);
    if (!compact && arr(v.names).length) {
      var names = el('div', 'fl-vnames');
      v.names.forEach(function (nm) { names.appendChild(data('span', 'fl-chip', nm)); });
      if (v.count > v.names.length) names.appendChild(data('span', 'muted small', '+' + (v.count - v.names.length)));
      row.appendChild(names);
    }
    list.appendChild(row);
  });
  c.appendChild(list);
  if (compact && vs.length > 3) c.appendChild(el('span', 'muted small', 'more under Updates'));
  return c;
}

/* ---- the pane ---------------------------------------------------------------------------------- */
/* The fleet is the whole of the agents: an account kept to some teams is refused it (api_fleet's
   _whole) - asked anyway, its pane was a red failure and a 403 in the console. Said calmly
   instead, nothing asked (hunt v2). */
function scopedOut() {
  var t = window.ACME_TEAMS;
  if (!t || typeof t.load !== 'function') return Promise.resolve(false);
  return t.load().then(function (d) { return !!(d && d.scoped && d.scoped.view); }, function () { return false; });
}
function scopedNote(root) {
  clear(root);
  var e = el('div', 'fl-empty');
  e.id = 'fl-scoped';
  e.appendChild(icon('people', 30));
  e.appendChild(el('b', '', 'The fleet is for whoever sees every certificate'));
  e.appendChild(el('p', 'muted', 'This account sees the certificates of its teams only - the agents of its targets are under Settings → Target agents.'));
  root.appendChild(e);
}
function pane(live) {
  var root = $('fl-root');
  if (!root) return;
  var ticket = ++V.ticket;
  if (!V.d && !root.firstChild) root.appendChild(el('div', 'fl-asking', 'Asking for the fleet…'));
  scopedOut().then(function (no) {
    if (ticket !== V.ticket) return;
    if (no) { clearTimeout(V.timer); scopedNote(root); return; }
    paneAsk(root, ticket, live);
  });
}
function paneAsk(root, ticket, live) {
  ask('fleet').then(function (d) {
    if (ticket !== V.ticket) return;
    V.d = d;
    liveFill(root, draw, !!live);
    explainWhatWasDrawn(root);
    if (V.tab === 'unmanaged' && V.um === null) loadUnmanaged();
  }).catch(function (e) {
    if (ticket !== V.ticket) return;
    clear(root);
    root.appendChild(el('p', 'ct-bad', tr('The fleet could not be asked') + ': ' + String((e && e.message) || e)));
  });
  /* again every 30 s while it is shown (a rollout, an agent coming back) */
  clearTimeout(V.timer);
  V.timer = setTimeout(function () {
    var r = $('fl-root');
    if (r && r.offsetParent && !document.hidden && !($('modal') && !$('modal').hidden)) pane(true);
  }, 30000);
}
/* after a change of one's own (a group saved, agents added): drawn whole at once - drawn "live"
   the button the dialog gave the focus back to kept its card as it was until it was left
   (1.0.208: an agent added to a group showed only after F5) */
function again() { pane(false); }
function draw(box) {
  var d = V.d;
  box.appendChild(hero(d));
  var tabs = el('div', 'fl-tabs');
  tabs.setAttribute('role', 'tablist');
  TABS.forEach(function (t) {
    var b = el('button', 'fl-tab' + (V.tab === t[0] ? ' on' : ''));
    b.type = 'button';
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', V.tab === t[0] ? 'true' : 'false');
    b.appendChild(icon(t[2], 15));
    b.appendChild(el('span', '', t[1]));
    var n = t[0] === 'groups' ? arr(d.groups).length : t[0] === 'agents' ? arr(d.agents).length
      : t[0] === 'templates' ? arr(d.templates).length : t[0] === 'unmanaged' ? (d.unmanaged || 0) : 0;
    if (n) b.appendChild(data('span', 'fl-tab-n' + (t[0] === 'unmanaged' ? ' warn' : ''), String(n)));
    b.onclick = function () {
      V.tab = t[0];
      try { localStorage.setItem('acme.fleet.tab', V.tab); } catch (e) { /* not kept */ }
      if (V.tab === 'unmanaged' && V.um === null) loadUnmanaged();
      liveFill($('fl-root'), draw, false);
      explainWhatWasDrawn($('fl-root'));
      var nb = $('fl-root').querySelector('.fl-tab.on');
      if (nb) nb.focus();
    };
    b.onkeydown = function (ev) {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      var bs = Array.prototype.slice.call(tabs.children), i = bs.indexOf(b);
      var nx = bs[(i + (ev.key === 'ArrowRight' ? 1 : bs.length - 1)) % bs.length];
      if (nx) { nx.click(); ev.preventDefault(); }
    };
    tabs.appendChild(b);
  });
  box.appendChild(tabs);
  var body = el('div', 'fl-view');
  box.appendChild(body);
  if (!arr(d.agents).length && V.tab !== 'templates' && V.tab !== 'unmanaged') {
    var e = el('div', 'fl-empty');
    e.appendChild(icon('terminal', 30));
    e.appendChild(el('b', '', 'No target agent yet'));
    e.appendChild(el('p', 'muted', 'A target “Server with acme-agent” joins the fleet once it has an agent - see Settings → Target agents.'));
    body.appendChild(e);
    return;
  }
  ({groups: drawGroups, agents: drawAgents, templates: drawTemplates, updates: drawUpdates, unmanaged: drawUnmanaged}[V.tab] || drawGroups)(body, d);
}

function hero(d) {
  var h = el('div', 'fl-hero');
  var left = el('div', 'fl-hero-ring');
  left.appendChild(ring(d.health, 128, 'agents'));
  left.appendChild(legend(d.health));
  h.appendChild(left);
  var mid = el('div', 'fl-hero-mid');
  var t = el('div', 'fl-hero-t');
  t.appendChild(el('b', '', 'The fleet at a glance'));
  mid.appendChild(t);
  var drifted = arr(d.agents).filter(function (a) { return a.drift && a.drift.state === 'differs'; }).length;
  var newer = arr(d.agents).filter(function (a) { return a.newer; }).length;
  var following = arr(d.agents).filter(function (a) { return a.template; }).length;
  var kinds = {};
  arr(d.agents).forEach(function (a) { kinds[a.kind] = (kinds[a.kind] || 0) + 1; });
  var tiles = el('div', 'fl-tiles');
  [['people', arr(d.groups).length, 'groups', '', 'groups'],
    ['shield', following + ' / ' + arr(d.agents).length, 'follow a template', '', 'agents'],
    ['flag', drifted, 'drifted from it', drifted ? 'warn' : '', 'agents'],
    ['up', newer, 'a newer agent offered', newer ? 'info' : '', 'updates'],
    ['search', d.unmanaged || 0, 'certificates not managed', d.unmanaged ? 'warn' : '', 'unmanaged']].forEach(function (x) {
    var b = el('button', 'fl-tile ' + x[3]);
    b.type = 'button';
    b.appendChild(icon(x[0], 16));
    b.appendChild(data('b', '', String(x[1])));
    b.appendChild(el('span', '', x[2]));
    b.onclick = function () {
      V.tab = x[4];
      try { localStorage.setItem('acme.fleet.tab', V.tab); } catch (e) { /* not kept */ }
      if (V.tab === 'unmanaged' && V.um === null) loadUnmanaged();
      liveFill($('fl-root'), draw, false);
    };
    tiles.appendChild(b);
  });
  mid.appendChild(tiles);
  var ks = el('div', 'fl-kinds');
  Object.keys(kinds).sort().forEach(function (k) {
    var c = el('span', 'fl-kind ' + k);
    c.appendChild(icon(kindIcon(k), 13));
    c.appendChild(el('span', '', kindWords(k)));
    c.appendChild(data('b', '', String(kinds[k])));
    ks.appendChild(c);
  });
  mid.appendChild(ks);
  h.appendChild(mid);
  var right = el('div', 'fl-hero-v');
  var vh = el('div', 'fl-hero-vh');
  vh.appendChild(el('b', '', 'Versions'));
  var off = el('span', 'muted small');
  off.appendChild(el('span', '', 'acme offers'));
  off.appendChild(noI18n(document.createTextNode(' ')));
  off.appendChild(data('span', 'mono', String(d.offered || '?')));
  vh.appendChild(off);
  right.appendChild(vh);
  right.appendChild(versionChart(d.versions, d.offered, true));
  if (d.rollout && ['canary', 'waiting', 'rest', 'held'].indexOf(d.rollout.phase) >= 0) {
    var ro = el('button', 'fl-ro-mini ' + (d.rollout.phase === 'held' ? 'warn' : 'info'));
    ro.type = 'button';
    ro.appendChild(icon('up', 13));
    ro.appendChild(el('span', '', d.rollout.phase === 'held' ? 'The rollout is held' : 'An update rollout is under way'));
    ro.onclick = function () { V.tab = 'updates'; liveFill($('fl-root'), draw, false); };
    right.appendChild(ro);
  }
  h.appendChild(right);
  return h;
}

/* ---- groups ----------------------------------------------------------------------------------- */
function drawGroups(body, d) {
  var top = el('div', 'fl-bar');
  top.appendChild(el('span', 'muted small', 'A group takes actions on all its agents at once and can name the template its agents follow. The canary group is updated first.'));
  top.appendChild(el('span', 'spacer'));
  if (FULL) {
    var nb = cmdButton('New group', 'add', 'primary small');
    nb.onclick = function () { groupEdit(null); };
    top.appendChild(nb);
  }
  body.appendChild(top);
  var grid = el('div', 'fl-groups');
  arr(d.groups).forEach(function (g) { grid.appendChild(groupCard(g)); });
  /* the agents in no group */
  var inGroup = {};
  arr(d.groups).forEach(function (g) { arr(g.members).forEach(function (x) { inGroup[x] = 1; }); });
  var loose = arr(d.agents).filter(function (a) { return !inGroup[a.id]; });
  if (loose.length) {
    var h = {ok: 0, warn: 0, bad: 0, idle: 0};
    loose.forEach(function (a) { h[a.health] = (h[a.health] || 0) + 1; });
    grid.appendChild(groupCard({id: '', name: tr('In no group'), color: 'slate', note: '', members: loose.map(function (a) { return a.id; }),
      health: h, template: '', template_title: '', drifted: 0, versions: [], newer: loose.filter(function (a) { return a.newer; }).length, loose: true}));
  }
  if (!grid.children.length) {
    var e = el('div', 'fl-empty');
    e.appendChild(icon('people', 30));
    e.appendChild(el('b', '', 'No group yet'));
    e.appendChild(el('p', 'muted', 'Put the agents of one kind together - web servers, mail, the canary ring - and act on all of them at once.'));
    grid.appendChild(e);
  }
  body.appendChild(grid);
}
function groupCard(g) {
  var c = el('div', 'fl-group c-' + (g.color || 'blue') + (g.loose ? ' loose' : ''));
  var head = el('div', 'fl-group-h');
  head.appendChild(ring(g.health, 64));
  var w = el('div', 'fl-group-w');
  var nm = el('div', 'fl-group-n');
  nm.appendChild(g.loose ? el('b', '', g.name) : data('b', '', g.name));
  if (g.canary) {
    var cb = el('span', 'tag violet fl-canary', 'canary');
    explain(cb, 'The canary ring: an update rollout updates these agents first, waits, and goes on with the rest only when they are healthy.');
    nm.appendChild(cb);
  }
  w.appendChild(nm);
  if (g.note) w.appendChild(data('span', 'fl-group-note', g.note));
  w.appendChild(el('span', 'fl-group-c', cnt(arr(g.members).length, 'agent', 'agents')));
  head.appendChild(w);
  if (FULL && !g.loose) {
    var eb = iconButton('edit', tr('Edit the group'));
    eb.classList.add('fl-edit');
    eb.setAttribute('aria-label', tr('Edit the group') + ' ' + g.name);
    eb.onclick = function () { groupEdit(g); };
    head.appendChild(eb);
  }
  c.appendChild(head);
  /* members as avatars */
  var mem = agentsOf(g.members);
  var av = el('div', 'fl-avs');
  mem.slice(0, 7).forEach(function (a) {
    var x = avatar(a.name, 'h-' + a.health);
    x.tabIndex = 0;
    x.setAttribute('role', 'button');
    x.setAttribute('aria-label', a.name);
    explain(x, a.name + ' - ' + tr(healthWords(a.health)) + (a.version ? ' · acme-agent ' + a.version : ''));
    x.onclick = x.onkeydown = function (ev) { if (ev.type === 'keydown' && ev.key !== 'Enter') return; openAgent(a); };
    av.appendChild(x);
  });
  if (mem.length > 7) av.appendChild(data('span', 'fl-av more', '+' + (mem.length - 7)));
  if (!mem.length) av.appendChild(el('span', 'muted small', 'No member yet.'));
  c.appendChild(av);
  /* the template and its drift, the versions */
  var facts = el('div', 'fl-group-f');
  var tf = el('div', 'fl-fact');
  tf.appendChild(icon('shield', 14));
  if (g.template) {
    var tt = tplByRef(g.template);
    tf.appendChild(tt && tt.builtin ? el('span', '', g.template_title) : data('span', '', g.template_title || '?'));
    tf.appendChild(el('span', 'tag ' + (g.drifted ? 'warn' : 'ok'), g.drifted ? cnt(g.drifted, 'drifted', 'drifted') : 'all match'));
  } else tf.appendChild(el('span', 'muted', g.loose ? 'each its own template' : 'no template'));
  facts.appendChild(tf);
  var vf = el('div', 'fl-fact');
  vf.appendChild(icon('up', 14));
  if (arr(g.versions).length) arr(g.versions).slice(0, 3).forEach(function (v) { vf.appendChild(data('span', 'fl-chip mono', v.version + ' ×' + v.count)); });
  else vf.appendChild(el('span', 'muted', 'no version said'));
  if (g.newer) vf.appendChild(el('span', 'tag info', cnt(g.newer, 'to update', 'to update')));
  facts.appendChild(vf);
  if (!g.loose) {
    var cf = el('div', 'fl-fact fl-cen-fact');
    cf.appendChild(icon('eye', 14));
    var chips = centralChips(g.settings || {});
    if (chips.length) chips.forEach(function (x) { cf.appendChild(x); });
    else cf.appendChild(el('span', 'muted', 'watching: each agent its own'));
    facts.appendChild(cf);
  }
  var gw = g.watch || {};
  if (gw.on) {
    var wf = el('div', 'fl-fact fl-watch-fact');
    wf.appendChild(icon('bell', 14));
    if (gw.n) {
      var wt = el('button', 'tag fl-wpill ' + (gw.bad ? 'bad' : 'warn'), cnt(gw.n, 'anomaly', 'anomalies'));
      wt.type = 'button';
      wt.onclick = function () { watchDialog(arr(g.members), g.loose ? '' : g.name); };
      wf.appendChild(wt);
      wf.appendChild(el('span', 'muted small', cnt(gw.agents, 'agent', 'agents')));
      if (gw.kept) wf.appendChild(el('span', 'fl-chip fl-wkept', cnt(gw.kept, 'to approve', 'to approve')));
    } else wf.appendChild(el('span', 'tag ok', 'all usual'));
    if (gw.on < arr(g.members).length) wf.appendChild(el('span', 'muted small', cnt(arr(g.members).length - gw.on, 'not watched', 'not watched')));
    facts.appendChild(wf);
  }
  c.appendChild(facts);
  /* actions on all of it */
  var acts = el('div', 'fl-group-a');
  var ids = arr(g.members);
  if (MANAGE && ids.length) {
    var a1 = cmdButton('Ask now', 'refresh', 'small');
    a1.onclick = function () { act('ask', ids, a1); };
    acts.appendChild(a1);
  }
  if (FULL && g.newer) {
    var a2 = cmdButton('Update', 'up', 'small');
    a2.onclick = function () { updateAsk(ids, a2); };
    acts.appendChild(a2);
  }
  if (ids.length) {
    var a3 = cmdButton('Compare', 'eye', 'small');
    explain(a3, 'Each agent’s policy against the template it should follow: the lines missing on the server and those it has besides.');
    a3.onclick = function () { driftView(ids, g.loose ? '' : g.name); };
    acts.appendChild(a3);
  }
  if (gw.on && ids.length) {
    var a8 = cmdButton('Anomalies', 'bell', 'small' + (gw.n ? ' fl-wbtn ' + (gw.bad ? 'bad' : 'warn') : ''));
    explain(a8, 'What the watching of the agents found - new networks, a policy changed or widened, drift, the clock, silence, the audit chain: checked again and approved for the whole group at once.');
    a8.onclick = function () { watchDialog(ids, g.loose ? '' : g.name); };
    acts.appendChild(a8);
  }
  if (FULL && !g.loose && ids.length) {
    var a6 = cmdButton(g.template_own ? 'Group template…' : 'Make a group template…', 'shield', 'small');
    explain(a6, 'A template made of what every member of the group allows alike - looked at first, then saved and given to the group.');
    a6.onclick = function () { groupTplDialog(g); };
    acts.appendChild(a6);
  }
  if (g.template_own && g.template) {
    var a7 = cmdButton('Check', 'check', 'small');
    explain(a7, 'Is the group’s template still what its members allow alike? What they allow alike now and it lacks, and what not every member allows any more.');
    a7.onclick = function () { tplCheckDialog(g.template); };
    acts.appendChild(a7);
  }
  if (FULL && g.loose && ids.length) {
    var a5 = cmdButton('Template…', 'shield', 'small');
    a5.onclick = function () { assignDialog(ids); };
    acts.appendChild(a5);
  }
  c.appendChild(acts);
  return c;
}
function openAgent(a) {
  var h = window.ACME_AGENTS && window.ACME_AGENTS.hands && window.ACME_AGENTS.hands();
  if (h && h.openTarget) h.openTarget(a.name);
}

/* ---- one group, made or changed ------------------------------------------------------------- */
function groupEdit(g) {
  var d = V.d || {};
  var F = {name: g ? g.name : '', color: g ? g.color || 'blue' : 'blue', note: g ? g.note || '' : '', template: g ? g.template || '' : '',
    canary: g ? !!g.canary : false, members: g ? arr(g.members).slice() : [],
    settings: Object.assign({}, g && g.settings || {})};
  modal(g ? 'Group ' + g.name : 'New group', function (body) {
    var f = el('div', 'fl-form');
    var nl = el('label', 'fl-field');
    nl.appendChild(el('span', 'fl-k', 'Name'));
    var ni = el('input', '');
    ni.type = 'text';
    ni.value = F.name;
    ni.maxLength = 80;
    ni.placeholder = 'Web servers';
    ni.oninput = function () { F.name = ni.value; };
    nl.appendChild(ni);
    f.appendChild(nl);
    var cl = el('div', 'fl-field');
    cl.appendChild(el('span', 'fl-k', 'Colour'));
    var sw = el('div', 'fl-swatches');
    sw.setAttribute('role', 'radiogroup');
    arr(d.colors).forEach(function (c) {
      var b = el('button', 'fl-sw c-' + c + (F.color === c ? ' on' : ''));
      b.type = 'button';
      b.setAttribute('role', 'radio');
      b.setAttribute('aria-checked', F.color === c ? 'true' : 'false');
      b.setAttribute('aria-label', c);
      b.onclick = function () {
        F.color = c;
        Array.prototype.forEach.call(sw.children, function (x) { x.classList.remove('on'); x.setAttribute('aria-checked', 'false'); });
        b.classList.add('on');
        b.setAttribute('aria-checked', 'true');
      };
      sw.appendChild(b);
    });
    cl.appendChild(sw);
    f.appendChild(cl);
    var tl = el('label', 'fl-field');
    tl.appendChild(el('span', 'fl-k', 'Its agents follow the template'));
    tl.appendChild(tplSelect(F.template, '', function (v) { F.template = v; }));
    f.appendChild(tl);
    var ol = el('label', 'fl-field');
    ol.appendChild(el('span', 'fl-k', 'Note'));
    var oi = el('textarea', '');
    oi.rows = 2;
    oi.value = F.note;
    oi.placeholder = 'What these servers are';
    oi.oninput = function () { F.note = oi.value; };
    ol.appendChild(oi);
    f.appendChild(ol);
    var cy = el('label', 'fl-check');
    var cyi = el('input', '');
    cyi.type = 'checkbox';
    cyi.checked = F.canary;
    cyi.onchange = function () { F.canary = cyi.checked; };
    cy.appendChild(cyi);
    cy.appendChild(el('span', '', 'The canary ring: updated first in an update rollout'));
    f.appendChild(cy);
    body.appendChild(f);
    body.appendChild(centralEditor(F.settings));
    /* the members, chosen */
    var mh = el('div', 'fl-mem-h');
    mh.appendChild(el('b', '', 'Members'));
    var q = el('input', 'fl-find ct-kind-find');
    q.type = 'search';
    q.placeholder = 'a name, a host, a version…';
    mh.appendChild(q);
    body.appendChild(mh);
    var list = el('div', 'fl-mem');
    body.appendChild(list);
    var paint = function () {
      clear(list);
      var s = q.value.trim().toLowerCase();
      arr(d.agents).forEach(function (a) {
        if (s && (a.name + ' ' + a.host + ' ' + a.version + ' ' + a.kind).toLowerCase().indexOf(s) < 0) return;
        var r = el('label', 'fl-mem-r');
        var cb = el('input', '');
        cb.type = 'checkbox';
        cb.checked = F.members.indexOf(a.id) >= 0;
        cb.onchange = function () {
          var i = F.members.indexOf(a.id);
          if (cb.checked && i < 0) F.members.push(a.id);
          if (!cb.checked && i >= 0) F.members.splice(i, 1);
        };
        r.appendChild(cb);
        r.appendChild(avatar(a.name, 'h-' + a.health + ' small'));
        var w = el('span', 'fl-mem-w');
        w.appendChild(data('b', '', a.name));
        w.appendChild(data('span', 'muted small', [kindWords(a.kind), a.host, a.version].filter(Boolean).join(' · ')));
        r.appendChild(w);
        list.appendChild(r);
      });
      if (!list.children.length) list.appendChild(el('p', 'muted small', 'No agent of that name.'));
    };
    q.oninput = paint;
    paint();
    setTimeout(function () { try { ni.focus(); } catch (e) { /* no focus */ } }, 30);
  }, [
    g ? {words: 'Delete group', icon: 'trash', go: function () {
      ask('fleet/group_delete', {id: g.id}).then(function () { toast(tr('the group is deleted'), 'good'); closeModal(); again(); }).catch(oops);
    }} : null,
    {words: 'Cancel', close: true},
    {words: g ? 'Save' : 'Make the group', cls: 'primary', icon: 'save', go: function (b) {
      if (!String(F.name).trim()) { toast(tr('a group needs a name'), 'bad'); return; }
      busy(b, true);
      ask('fleet/group_save', {id: g ? g.id : '', name: F.name, color: F.color, note: F.note, template: F.template, canary: F.canary,
        members: F.members, settings: F.settings}).then(function () {
        toast(tr('the group is saved'), 'good');
        closeModal();
        again();
      }).catch(oops).then(function () { busy(b, false); });
    }}
  ], 'fl-box');
}
/* ---- what a group sets for its agents (1.0.193) ------------------------------------------- */
var CENTRAL = [
  {key: 'audit', icon: 'history', title: 'Audit chain', words: 'Every job the agent takes, does or refuses, in a chain of hashes compared with what acme sent.'},
  {key: 'anomaly', icon: 'bell', title: 'Anomaly alerts', words: 'A new network, its policy changed or widened, drift, its clock, silence, an older version.'},
  {key: 'rotate', icon: 'key', title: 'Key rotation', words: 'acme’s command key and the agent’s key for secrets changed on a schedule.'},
  {key: 'health', icon: 'pulse', title: 'What the service serves', words: 'After a deployment and every six hours: which certificate the service itself serves.'}
];
var CENTRAL_DAYS = [30, 60, 90, 180, 365];
function centralOn(st, k) { return k === 'health' ? st[k] === 'on' : st[k] === true; }
function centralSet(st, k) { return k === 'health' ? (st[k] === 'on' || st[k] === 'off') : typeof st[k] === 'boolean'; }
function centralEditor(S) {
  var box = el('section', 'fl-cen');
  var h = el('div', 'fl-cen-h');
  var hi = el('span', 'fl-cen-hi');
  hi.appendChild(icon('shield', 17));
  h.appendChild(hi);
  var hw = el('div', 'fl-cen-hw');
  hw.appendChild(el('b', '', 'What the group sets for its agents'));
  hw.appendChild(el('span', 'muted small', 'Watching this agent, the same on every member. What an agent has set on its card is kept as it was: it counts again once the group lets go - the agent taken out, the group deleted, or “Each its own” here.'));
  h.appendChild(hw);
  box.appendChild(h);
  var list = el('div', 'fl-cen-l');
  CENTRAL.forEach(function (c) {
    var r = el('div', 'fl-cen-r');
    var paint = function () {
      var set = centralSet(S, c.key), on = set && centralOn(S, c.key);
      r.className = 'fl-cen-r ' + (set ? (on ? 'on' : 'off') : 'own');
    };
    var ic = el('span', 'fl-cen-ic');
    ic.appendChild(icon(c.icon, 16));
    r.appendChild(ic);
    var w = el('div', 'fl-cen-w');
    w.appendChild(el('b', '', c.title));
    w.appendChild(el('span', 'muted small', c.words));
    r.appendChild(w);
    var ctl = el('div', 'fl-cen-c');
    var seg = el('div', 'fl-seg fl-cen-seg');
    seg.setAttribute('role', 'radiogroup');
    seg.setAttribute('aria-label', tr(c.title));
    var days = null;
    var pick = function (v) {
      if (v === '') delete S[c.key];
      else S[c.key] = c.key === 'health' ? v : v === 'on';
      if (c.key === 'rotate' && v !== 'on') delete S.rotate_days;
      if (c.key === 'rotate' && v === 'on' && !S.rotate_days) S.rotate_days = 90;
      Array.prototype.forEach.call(seg.children, function (b) {
        var y = b._v === v;
        b.classList.toggle('on', y);
        b.setAttribute('aria-checked', y ? 'true' : 'false');
      });
      if (days) { days.hidden = v !== 'on'; days._sel.value = String(S.rotate_days || 90); }
      paint();
    };
    var cur = centralSet(S, c.key) ? (centralOn(S, c.key) ? 'on' : 'off') : '';
    [['', 'Each its own'], ['on', 'On'], ['off', 'Off']].forEach(function (x) {
      var b = el('button', 'fl-seg-b ' + (x[0] || 'own'), x[1]);
      b.type = 'button';
      b._v = x[0];
      b.setAttribute('role', 'radio');
      b.onclick = function () { pick(x[0]); };
      seg.appendChild(b);
    });
    ctl.appendChild(seg);
    if (c.key === 'rotate') {
      days = el('label', 'fl-cen-days');
      days.appendChild(el('span', 'muted small', 'every'));
      var sel = el('select', '');
      sel.setAttribute('aria-label', tr('Change every'));
      var have = Number(S.rotate_days || 90);
      (CENTRAL_DAYS.indexOf(have) >= 0 ? CENTRAL_DAYS : CENTRAL_DAYS.concat([have]).sort(function (a, b) { return a - b; })).forEach(function (d) {
        var o = el('option', '', d + ' days');
        o.value = String(d);
        sel.appendChild(o);
      });
      sel.onchange = function () { S.rotate_days = Number(sel.value); };
      days._sel = sel;
      days.appendChild(sel);
      ctl.appendChild(days);
    }
    r.appendChild(ctl);
    list.appendChild(r);
    pick(cur);
  });
  box.appendChild(list);
  var foot = el('p', 'fl-cen-foot muted small');
  foot.appendChild(icon('info', 13));
  foot.appendChild(el('span', '', 'An agent in more groups: the first one that sets a setting decides it - the canary ring first, then by name. Switched on by the group, the audit chain is compared from that moment.'));
  box.appendChild(foot);
  return box;
}
function centralChips(st) {
  var out = [];
  CENTRAL.forEach(function (c) {
    if (!centralSet(st, c.key)) return;
    var on = centralOn(st, c.key);
    var x = el('span', 'fl-cen-chip ' + (on ? 'on' : 'off'));
    x.appendChild(icon(c.icon, 12));
    x.appendChild(el('span', '', c.title));
    x.appendChild(el('b', '', on ? (c.key === 'rotate' && st.rotate_days ? tr('{0} days').replace('{0}', st.rotate_days) : tr('on')) : tr('off')));
    out.push(x);
  });
  return out;
}
function tplSelect(value, platform, change) {
  var s = el('select', '');
  var o0 = el('option', '', '- none -');
  o0.value = '';
  s.appendChild(o0);
  [['linux', 'Linux'], ['windows', 'Windows']].forEach(function (p) {
    if (platform && platform !== p[0]) return;
    var og = el('optgroup', '');
    og.label = p[1];
    arr(V.d && V.d.templates).filter(function (t) { return t.platform === p[0]; }).forEach(function (t) {
      var o = el('option', '', t.title + (t.builtin ? '' : ' ★'));
      if (!t.builtin) noI18n(o);
      o.value = t.ref;
      if (t.ref === value) o.selected = true;
      og.appendChild(o);
    });
    if (og.children.length) s.appendChild(og);
  });
  s.onchange = function () { change(s.value); };
  return s;
}

/* ---- agents ---------------------------------------------------------------------------------- */
function selected() { return Object.keys(V.sel).filter(function (k) { return V.sel[k]; }).map(Number).filter(function (i) { return agentById(i); }); }
function drawAgents(body, d) {
  var top = el('div', 'fl-bar');
  var q = el('input', 'fl-find ct-kind-find');
  q.type = 'search';
  q.placeholder = 'a name, a host, a group, a version…';
  q.value = V.q;
  q.setAttribute('aria-label', 'Find an agent');
  top.appendChild(q);
  var seg = el('div', 'fl-seg');
  V.health = V.health || '';
  [['', 'all'], ['bad', 'in trouble'], ['warn', 'to look at'], ['anom', 'anomalies'], ['drift', 'drifted'], ['newer', 'to update']].forEach(function (x) {
    var b = el('button', 'fl-seg-b' + (V.health === x[0] ? ' on' : ''), x[1]);
    b.type = 'button';
    b.setAttribute('aria-pressed', V.health === x[0] ? 'true' : 'false');
    b.onclick = function () { V.health = x[0]; liveFill($('fl-root'), draw, false); };
    seg.appendChild(b);
  });
  top.appendChild(seg);
  body.appendChild(top);
  var list = el('div', 'fl-agents');
  list.setAttribute('role', 'list');
  body.appendChild(list);
  var bar = el('div', 'fl-bulk');
  body.appendChild(bar);
  var gname = {};
  arr(d.groups).forEach(function (g) { gname[g.id] = g; });
  var paint = function () {
    clear(list);
    var s = q.value.trim().toLowerCase();
    var rows = arr(d.agents).filter(function (a) {
      if (V.health === 'bad' && a.health !== 'bad') return false;
      if (V.health === 'warn' && a.health !== 'warn') return false;
      if (V.health === 'drift' && !(a.drift && a.drift.state === 'differs')) return false;
      if (V.health === 'newer' && !a.newer) return false;
      if (V.health === 'anom' && !(a.watch && a.watch.n)) return false;
      if (!s) return true;
      var g = arr(a.groups).map(function (x) { return (gname[x] || {}).name || ''; }).join(' ');
      return (a.name + ' ' + a.host + ' ' + a.version + ' ' + a.kind + ' ' + g + ' ' + (a.template ? a.template.title : '')).toLowerCase().indexOf(s) >= 0;
    });
    var all = el('label', 'fl-arow fl-ahead');
    var ac = el('input', '');
    ac.type = 'checkbox';
    ac.setAttribute('aria-label', 'Choose every agent shown');
    ac.checked = rows.length > 0 && rows.every(function (a) { return V.sel[a.id]; });
    ac.onchange = function () { rows.forEach(function (a) { V.sel[a.id] = ac.checked; }); paint(); };
    all.appendChild(ac);
    all.appendChild(el('span', 'fl-a-name', 'Agent'));
    all.appendChild(el('span', 'fl-a-st', 'State'));
    all.appendChild(el('span', 'fl-a-ver', 'Version'));
    all.appendChild(el('span', 'fl-a-grp', 'Groups'));
    all.appendChild(el('span', 'fl-a-tpl', 'Template'));
    list.appendChild(all);
    rows.forEach(function (a) { list.appendChild(agentRow(a, gname, function () {
      ac.checked = rows.length > 0 && rows.every(function (x) { return V.sel[x.id]; });
      paintBulk();
    })); });
    if (!rows.length) list.appendChild(el('p', 'muted small fl-none', 'No agent fits.'));
    paintBulk();
  };
  var paintBulk = function () {
    clear(bar);
    var ids = selected();
    bar.classList.toggle('on', ids.length > 0);
    if (!ids.length) return;
    bar.appendChild(data('b', 'fl-bulk-n', String(ids.length)));
    bar.appendChild(el('span', 'fl-bulk-w', 'chosen'));
    if (MANAGE) { var b1 = cmdButton('Ask now', 'refresh', 'small'); b1.onclick = function () { act('ask', ids, b1); }; bar.appendChild(b1); }
    if (FULL) { var b2 = cmdButton('Update', 'up', 'small'); b2.onclick = function () { updateAsk(ids, b2); }; bar.appendChild(b2); }
    if (ids.some(function (i) { return (agentById(i) || {}).watch; })) {
      var b6 = cmdButton('Anomalies…', 'bell', 'small');
      b6.onclick = function () { watchDialog(ids, ''); };
      bar.appendChild(b6);
    }
    var b3 = cmdButton('Compare with the template', 'eye', 'small fl-cmp');
    b3.onclick = function () { driftView(ids, ''); };
    bar.appendChild(b3);
    if (FULL) {
      var b4 = cmdButton('Template…', 'shield', 'small');
      b4.onclick = function () { assignDialog(ids); };
      bar.appendChild(b4);
      if (arr(d.groups).length) {
        var b5 = cmdButton('Add to a group…', 'people', 'small');
        b5.onclick = function () { addToGroup(ids); };
        bar.appendChild(b5);
      }
    }
    var x = cmdButton('', 'close', 'small fl-bulk-x');
    x.setAttribute('aria-label', 'Choose none');
    x.title = 'Choose none';
    x.onclick = function () { V.sel = {}; paint(); };
    bar.appendChild(x);
  };
  V.paintAgents = paint;
  q.oninput = function () { V.q = q.value; paint(); };
  paint();
}
function agentRow(a, gname, repaint) {
  var r = el('div', 'fl-arow h-' + a.health + (V.sel[a.id] ? ' sel' : ''));
  r.setAttribute('role', 'listitem');
  var cb = el('input', '');
  cb.type = 'checkbox';
  cb.checked = !!V.sel[a.id];
  cb.setAttribute('aria-label', tr('Choose') + ' ' + a.name);
  cb.onchange = function () { V.sel[a.id] = cb.checked; r.classList.toggle('sel', cb.checked); repaint(); };
  r.appendChild(cb);
  var n = el('div', 'fl-a-name');
  n.appendChild(avatar(a.name, 'h-' + a.health + ' small'));
  var nw = el('div', 'fl-a-nw');
  var nb = data('button', 'fl-link', a.name);
  nb.type = 'button';
  nb.onclick = function () { openAgent(a); };
  nw.appendChild(nb);
  var sub = el('span', 'fl-a-sub');
  sub.appendChild(icon(kindIcon(a.kind), 12));
  sub.appendChild(el('span', '', kindWords(a.kind)));
  if (a.host) { sub.appendChild(noI18n(document.createTextNode(' · '))); sub.appendChild(data('span', 'mono', a.host)); }
  nw.appendChild(sub);
  n.appendChild(nw);
  r.appendChild(n);
  var st = el('div', 'fl-a-st');
  var st1 = el('div', 'fl-a-st1');
  st1.appendChild(statePill(a));
  st.appendChild(st1);
  if (arr(a.why).length && a.health === 'warn') {
    var w = el('span', 'fl-why ' + a.health, a.why[0]);
    if (a.why.length > 1) explain(w, a.why.map(tr).join('\n'));
    st.appendChild(w);
  }
  if (a.watch && a.watch.n) {
    var wb = el('button', 'fl-wchip ' + (a.watch.worst === 'bad' ? 'bad' : 'warn'), '');
    wb.type = 'button';
    wb.appendChild(icon('bell', 12));
    wb.appendChild(data('span', '', String(a.watch.n)));
    wb.setAttribute('aria-label', tr('Anomalies of') + ' ' + a.name);
    explain(wb, cnt(a.watch.n, 'anomaly', 'anomalies') + (a.watch.kept + a.watch.problems ? ' · ' + cnt(a.watch.kept + a.watch.problems, 'to approve', 'to approve') : ''));
    wb.onclick = function () { watchDialog([a.id], a.name); };
    st.appendChild(wb);
  }
  /* 1.0.214: this one agent asked now - its state, policy and drift checked again */
  if (MANAGE && a.joined !== false) {
    var re = iconButton('refresh', tr('Ask now and check') + ' - ' + a.name);
    re.classList.add('fl-a-re');
    explain(re, 'Ask this agent now: its state, its policy and how far it drifted from its template are checked again.');
    re.onclick = function () {
      recheck([a.id], re).then(function () { toast(tr('asked and checked again') + ': ' + a.name, 'good'); }).catch(oops);
    };
    st1.appendChild(re);
  }
  r.appendChild(st);
  var v = el('div', 'fl-a-ver');
  v.appendChild(data('span', 'mono', a.version || '–'));
  if (a.newer) {
    var up = el('span', 'tag info', 'newer offered');
    explain(up, a.self_update ? 'Its policy lets acme update it (allow self-update).' : 'Its policy has no allow self-update: it is updated by hand on the server.');
    v.appendChild(up);
  }
  r.appendChild(v);
  var g = el('div', 'fl-a-grp');
  arr(a.groups).forEach(function (x) {
    var gg = gname[x];
    if (gg) g.appendChild(data('span', 'fl-gchip c-' + (gg.color || 'blue'), gg.name));
  });
  if (!g.children.length) g.appendChild(el('span', 'muted small', '–'));
  r.appendChild(g);
  var t = el('div', 'fl-a-tpl');
  if (a.template) {
    var tt = tplByRef(a.template.ref);
    t.appendChild(tt && tt.builtin ? el('span', 'fl-tname', a.template.title) : data('span', 'fl-tname', a.template.title));
    var ds = (a.drift || {}).state;
    var pill = el('button', 'tag fl-dpill ' + (ds === 'matches' ? 'ok' : ds === 'differs' ? 'warn' : 'dim'),
      ds === 'matches' ? 'matches' : ds === 'differs' ? 'drifted' : ds === 'other' ? 'other platform' : 'not asked yet');
    pill.type = 'button';
    pill.onclick = function () { driftView([a.id], ''); };
    if (ds === 'differs') explain(pill, tr('missing on the server') + ': ' + a.drift.missing + ' · ' + tr('besides it') + ': ' + a.drift.extra);
    t.appendChild(pill);
  } else t.appendChild(el('span', 'muted small', 'none'));
  if (a.template || a.addon) {
    var ab = el('button', 'fl-addon-b' + (a.addon ? ' has' : ''), '');
    ab.type = 'button';
    ab.appendChild(icon(a.addon ? 'list' : 'add', 12));
    ab.appendChild(a.addon ? data('span', '', '+' + a.addon) : el('span', '', 'add-on'));
    ab.setAttribute('aria-label', tr('The add-on of') + ' ' + a.name);
    explain(ab, a.addon ? tr('Its add-on: lines only this server needs, on top of its template') + ' (' + a.addon + ')'
      : 'No add-on: the lines only this server needs, on top of its template, can be kept here.');
    ab.onclick = function () { addonDialog(a); };
    t.appendChild(ab);
    /* 1.0.214: all of its policy - the template and the add-on merged - as commands */
    var pb = el('button', 'fl-pcmd-b', '');
    pb.type = 'button';
    pb.appendChild(icon('copy', 12));
    pb.appendChild(el('span', '', 'commands'));
    pb.setAttribute('aria-label', tr('All the policy commands of') + ' ' + a.name);
    explain(pb, 'Every allow line this server should have - its template and its add-on together - copied as commands for its command line, and shown.');
    pb.onclick = function () { policyCmds(a, pb); };
    t.appendChild(pb);
  }
  r.appendChild(t);
  return r;
}

/* ---- actions ---------------------------------------------------------------------------------- */
function act(action, ids, button) {
  if (button) busy(button, true);
  ask('fleet/act', {action: action, ids: ids}, 60).then(function (x) {
    toast(action === 'ask' ? tr('the agents are asked now') : tr('the agents are being updated'), 'good');
    if (x && x.job_id) follow(x.job_id);
  }).catch(oops).then(function () { if (button) busy(button, false); });
}
/** 1.0.214: the agents asked now and the answer waited for (the job's end, two minutes at most);
    the pane redrawn behind - an open window stays. */
function recheck(ids, button) {
  if (button) busy(button, true);
  return ask('fleet/act', {action: 'ask', ids: ids}, 60).then(function (x) {
    if (!x || !x.job_id) return null;
    return new Promise(function (done) {
      var n = 0;
      var look = function () {
        ask('certs/job?id=' + encodeURIComponent(x.job_id)).then(function (j) {
          if (j && j.job && j.job.live && n++ < 60) setTimeout(look, 2000); else done(j);
        }).catch(function () { done(null); });
      };
      setTimeout(look, 1200);
    });
  }).then(function (j) {
    if (button) busy(button, false);
    pane(true);
    return j;
  }, function (e) { if (button) busy(button, false); throw e; });
}
/** A job of the fleet followed: its steps shown (jobPeek), the pane asked again when it ends. */
function follow(jid) {
  if (window.ACME_CERTS && window.ACME_CERTS.jobPeek) window.ACME_CERTS.jobPeek(jid);
  var n = 0;
  var look = function () {
    ask('certs/job?id=' + encodeURIComponent(jid)).then(function (x) {
      if (x && x.job && x.job.live && n++ < 200) setTimeout(look, 2500);
      else pane(true);
    }).catch(function () { pane(true); });
  };
  setTimeout(look, 1500);
}
function updateAsk(ids, button) {
  var ags = agentsOf(ids).filter(function (a) { return a.newer; });
  if (!ags.length) { toast(tr('every one of them runs the newest agent'), 'good'); return; }
  modalSure(tr('Update the agents') + ' (' + ags.length + ')? ' + tr('Only those whose policy allows it are updated; each checks the package’s signature itself.'), function () {
    act('update', ags.map(function (a) { return a.id; }), button);
  }, 'Update');
}
function assignDialog(ids) {
  var ags = agentsOf(ids);
  var plats = {};
  ags.forEach(function (a) { plats[a.platform] = 1; });
  var only = Object.keys(plats).length === 1 ? Object.keys(plats)[0] : '';
  var F = {ref: ''};
  modal('The template of ' + cnt(ags.length, 'agent', 'agents'), function (body) {
    body.appendChild(el('p', 'small muted', 'Each of these agents should follow this template - before the template of its groups. It is documentation, as a design is: acme never sends a policy; the drift says where a server differs.'));
    var l = el('label', 'fl-field');
    l.appendChild(el('span', 'fl-k', 'Template'));
    l.appendChild(tplSelect('', only, function (v) { F.ref = v; }));
    body.appendChild(l);
    var av = el('div', 'fl-avs');
    ags.slice(0, 20).forEach(function (a) { av.appendChild(avatar(a.name, 'h-' + a.health + ' small')); });
    body.appendChild(av);
  }, [{words: 'Cancel', close: true}, {words: 'Set it', cls: 'primary', icon: 'save', go: function (b) {
    busy(b, true);
    ask('fleet/assign', {ids: ids, template: F.ref}).then(function () {
      toast(F.ref ? tr('the template is set') : tr('the template is taken away'), 'good');
      closeModal();
      again();
    }).catch(oops).then(function () { busy(b, false); });
  }}], true);
}
function addToGroup(ids) {
  var F = {g: arr(V.d.groups)[0] ? V.d.groups[0].id : ''};
  modal('Add to a group', function (body) {
    var l = el('label', 'fl-field');
    l.appendChild(el('span', 'fl-k', 'Group'));
    var s = el('select', '');
    noI18n(s);
    arr(V.d.groups).forEach(function (g) { var o = el('option', '', g.name); o.value = g.id; s.appendChild(o); });
    s.onchange = function () { F.g = s.value; };
    l.appendChild(s);
    body.appendChild(l);
  }, [{words: 'Cancel', close: true}, {words: 'Add', cls: 'primary', icon: 'add', go: function (b) {
    var g = groupById(F.g);
    if (!g) return;
    busy(b, true);
    var mem = arr(g.members).slice();
    ids.forEach(function (i) { if (mem.indexOf(i) < 0) mem.push(i); });
    ask('fleet/group_save', {id: g.id, members: mem}).then(function () {
      toast(tr('added to the group'), 'good');
      closeModal();
      again();
    }).catch(oops).then(function () { busy(b, false); });
  }}], true);
}

/* ---- the drift: each agent's policy against its template --------------------------------------- */
/* ---- anomalies and the audit chain of many agents (1.0.213) ---------------------------------- */
var WATCH_KIND = {quiet: ['silent', 'clock'], clock: ['clock', 'clock'], version: ['older agent', 'up'], drift: ['policy drift', 'shield'],
  template: ['template drift', 'shield'], cmdkey: ['command key', 'key'], network: ['new network', 'globe'], net: ['new network', 'globe'],
  policy: ['policy changed', 'shield'], widened: ['policy widened', 'shield']};
function watchKind(k) { return WATCH_KIND[k] || [k || 'anomaly', 'bell']; }
function watchItem(i, tone, win, ha) {
  var x = el('div', 'fl-wi ' + (i.level === 'bad' ? 'bad' : 'warn') + (tone ? ' ' + tone : ''));
  var k = watchKind(i.kind);
  var ic = el('span', 'fl-wi-ic');
  ic.appendChild(icon(k[1], 14));
  x.appendChild(ic);
  var w = el('div', 'fl-wi-w');
  var h = el('div', 'fl-wi-h');
  h.appendChild(el('span', 'fl-wi-k', k[0]));
  if (i.at) h.appendChild(el('span', 'muted small', ago(i.at)));
  w.appendChild(h);
  w.appendChild(el('div', 'fl-wi-t', i.words));
  if (arr(i.added).length || arr(i.removed).length) {
    var diff = el('div', 'fl-diff fl-wi-diff');
    arr(i.added).forEach(function (l) { var y = el('div', 'fl-diff-l add'); y.appendChild(data('span', 'fl-diff-mk', '+')); y.appendChild(data('code', '', l)); diff.appendChild(y); });
    arr(i.removed).forEach(function (l) { var y = el('div', 'fl-diff-l del'); y.appendChild(data('span', 'fl-diff-mk', '−')); y.appendChild(data('code', '', l)); diff.appendChild(y); });
    w.appendChild(diff);
    /* 1.0.217: the lines the server lacks (a drift from its template or its design) as the
       commands that add them - as in Compare */
    if (arr(i.added).length && (i.kind === 'template' || i.kind === 'drift' || i.kind === 'audit')) w.appendChild(cmdBlock(i.added, !!win, 'missing on the server', ha));
  }
  x.appendChild(w);
  return x;
}
function watchCard(r, act) {
  var c = el('div', 'fl-wcard ' + r.worst);
  var h = el('div', 'fl-wcard-h');
  h.appendChild(avatar(r.name, 'small h-' + (r.worst === 'ok' ? 'ok' : r.worst)));
  var w = el('div', 'fl-wcard-w');
  var nb = data('button', 'fl-link', r.name);
  nb.type = 'button';
  nb.onclick = function () { var a = agentById(r.id); if (a) openAgent(a); };
  w.appendChild(nb);
  var sub = el('div', 'fl-wcard-sub');
  sub.appendChild(el('span', 'fl-chip ' + (r.anomaly ? 'on' : 'off'), r.anomaly ? 'anomaly alerts on' : 'anomaly alerts off'));
  sub.appendChild(el('span', 'fl-chip ' + (r.audit ? 'on' : 'off'), r.audit ? 'audit chain on' : 'audit chain off'));
  if (r.acked && r.acked.at) {
    var ak = el('span', 'muted small', 'approved');
    ak.appendChild(noI18n(document.createTextNode(' ' + ago(r.acked.at) + ' · ')));
    ak.appendChild(data('span', '', r.acked.by || ''));
    sub.appendChild(ak);
  }
  w.appendChild(sub);
  h.appendChild(w);
  var n = r.kept.length + r.problems.length;
  if (FULL && n) {
    var b = cmdButton('Approve', 'check', 'small primary');
    explain(b, 'What was kept is put away and what the agent is now becomes its usual.');
    b.onclick = function () { act([r.id], b); };
    h.appendChild(b);
  }
  c.appendChild(h);
  if (r.kept.length) {
    var s1 = gtSection('Kept until looked at', r.kept.length, 'del', 'bell', 'Approve to make what the agent is now its usual');
    var l1 = el('div', 'fl-wlist');
    r.kept.forEach(function (i) { l1.appendChild(watchItem(i)); });
    s1.appendChild(l1);
    c.appendChild(s1);
  }
  if (r.problems.length) {
    var s2 = gtSection('The audit chain does not agree', r.problems.length, 'bad', 'flag', 'What the agent wrote against what acme saw');
    var l2 = el('div', 'fl-wlist');
    r.problems.forEach(function (i) { l2.appendChild(watchItem({kind: i.kind, words: i.words, at: i.at, level: 'bad'})); });
    s2.appendChild(l2);
    c.appendChild(s2);
  }
  if (r.live.length) {
    var s3 = gtSection('So right now', r.live.length, 'info', 'eye', 'They go away by themselves once fixed on the server - approving does not hide them');
    var l3 = el('div', 'fl-wlist');
    var rwin = (agentById(r.id) || {}).platform === 'windows';
    var rha = synoAg(agentById(r.id)) ? 'syno' : haAg(agentById(r.id));
    r.live.forEach(function (i) { l3.appendChild(watchItem(i, 'live', rwin, rha)); });
    s3.appendChild(l3);
    c.appendChild(s3);
  }
  return c;
}
/** What the watching of the chosen agents found: checked again, approved one by one or all. */
function watchDialog(ids, title) {
  var W = null, S = {rows: []};
  var draw2 = function (rows, done) {
    clear(W);
    S.rows = rows;
    var watched = rows.filter(function (r) { return r.anomaly || r.audit; });
    var off = rows.filter(function (r) { return !(r.anomaly || r.audit); });
    var found = watched.filter(function (r) { return r.n; });
    var calm = watched.filter(function (r) { return !r.n; });
    var kept = 0, live = 0, probs = 0;
    watched.forEach(function (r) { kept += r.kept.length; live += r.live.length; probs += r.problems.length; });
    var hero = el('div', 'fl-whero ' + (probs || found.some(function (r) { return r.worst === 'bad'; }) ? 'bad' : found.length ? 'warn' : 'ok'));
    var big = el('div', 'fl-whero-big');
    var bi = el('span', 'fl-whero-ic');
    bi.appendChild(icon(found.length ? 'bell' : 'check', 26));
    big.appendChild(bi);
    var bw = el('div', '');
    bw.appendChild(el('b', '', found.length ? cnt(found.length, 'agent needs a look', 'agents need a look') : 'Every watched agent is as usual'));
    bw.appendChild(el('span', 'muted small', cnt(watched.length, 'agent watched', 'agents watched')));
    big.appendChild(bw);
    hero.appendChild(big);
    var tiles = el('div', 'fl-whero-tiles');
    [[kept, 'to approve', 'warn', 'bell'], [probs, 'audit chain', 'bad', 'flag'], [live, 'right now', 'info', 'eye'], [calm.length, 'as usual', 'ok', 'check']].forEach(function (t) {
      var x = el('div', 'fl-wtile ' + t[2] + (t[0] ? '' : ' zero'));
      var xi = el('span', 'fl-wtile-ic');
      xi.appendChild(icon(t[3], 14));
      x.appendChild(xi);
      x.appendChild(data('b', '', String(t[0])));
      x.appendChild(el('span', '', t[1]));
      tiles.appendChild(x);
    });
    hero.appendChild(tiles);
    W.appendChild(hero);
    if (done) {
      W.appendChild(done.length ? gtBanner('ok', 'check', cnt(done.length, 'agent approved', 'agents approved'),
        'What each is now is its usual from here; a change after this is said again.')
        : gtBanner('ok', 'check', 'Nothing to approve', 'Nothing was kept on the chosen agents.'));
    }
    found.forEach(function (r) { W.appendChild(watchCard(r, approve)); });
    if (calm.length) {
      var c = el('div', 'fl-wcalm');
      var ci = el('span', 'fl-wcalm-h');
      ci.appendChild(icon('check', 14));
      ci.appendChild(el('span', '', 'As usual'));
      c.appendChild(ci);
      calm.forEach(function (r) { var x = el('span', 'fl-gt-m ok'); x.appendChild(avatar(r.name, 'tiny h-ok')); x.appendChild(data('span', '', r.name)); c.appendChild(x); });
      W.appendChild(c);
    }
    if (off.length) {
      var o = el('div', 'fl-wcalm off');
      var oi = el('span', 'fl-wcalm-h');
      oi.appendChild(icon('eye', 14));
      oi.appendChild(el('span', '', 'Not watched'));
      o.appendChild(oi);
      off.forEach(function (r) { var x = el('span', 'fl-gt-m idle'); x.appendChild(avatar(r.name, 'tiny h-idle')); x.appendChild(data('span', '', r.name)); o.appendChild(x); });
      o.appendChild(el('span', 'muted small fl-wcalm-hint', 'Switch on anomaly alerts or the audit chain on the agent’s card, or for the whole group in its settings.'));
      W.appendChild(o);
    }
    explainWhatWasDrawn(W);
  };
  var load = function (b, check, done) {
    if (b) busy(b, true);
    var t0 = modalTicket();
    var p = check ? ask('fleet/watch_check', {ids: ids}) : ask('fleet/watch?ids=' + ids.join(','));
    return p.then(function (x) { if (modalStill(t0)) draw2(arr(x && x.rows), done); return arr(x && x.rows); })
      .catch(function (e) { if (modalStill(t0)) { clear(W); W.appendChild(el('p', 'ct-bad', String((e && e.message) || e))); } return null; })
      .then(function (rows) { if (b) busy(b, false); return rows; });
  };
  /* 1.0.219: Check and Approve all ask the agents first - a line allowed on the server since is
     seen at once, without closing the window and asking from the row */
  var fresh = function (b) {
    busy(b, true);
    var t0 = modalTicket();
    if (modalStill(t0)) { clear(W); W.appendChild(el('div', 'fl-asking', 'Asking the agents…')); }
    return (MANAGE ? recheck(ids) : Promise.resolve(null)).catch(function () { return null; })
      .then(function () { busy(b, false); return modalStill(t0) ? load(b, true) : null; });
  };
  var approve = function (which, b) {
    busy(b, true);
    var t0 = modalTicket();
    ask('fleet/watch_ack', {ids: which, what: 'both'}).then(function (x) {
      toast(arr(x.done).length ? tr('approved') : tr('nothing to approve'), 'good');
      if (modalStill(t0)) draw2(arr(x.rows).length === ids.length ? arr(x.rows) : S.rows.map(function (r) {
        var n = arr(x.rows).filter(function (y) { return y.id === r.id; })[0];
        return n || r;
      }), arr(x.done));
      pane(true);
    }).catch(oops).then(function () { busy(b, false); });
  };
  modal(title ? tr('Anomalies') + ' - ' + title : tr('Anomalies'), function (body) {
    W = el('div', 'fl-watch');
    W.appendChild(el('div', 'fl-asking', 'Reading what the watching found…'));
    body.appendChild(W);
    load();
  }, [
    {words: 'Close', close: true},
    {words: 'Check', icon: 'refresh', noConfirm: true, go: function (b) { fresh(b); }},
    FULL ? {words: 'Approve all', cls: 'primary', icon: 'check', noConfirm: true, go: function (b) {
      fresh(b).then(function (rows) {
        if (!rows) return;
        var todo = rows.filter(function (r) { return arr(r.kept).length || arr(r.problems).length; }).map(function (r) { return r.id; });
        if (!todo.length) {
          var live = rows.some(function (r) { return arr(r.live).length; });
          toast(tr(live ? 'nothing to approve - what is left goes away once fixed on the server' : 'all as usual'), 'good');
          return;
        }
        approve(todo, b);
      });
    }} : null
  ], 'fl-box');
}
function driftView(ids, title) {
  modal(title ? 'Compared with the template: ' + title : 'Compared with the template', function (body) {
    var w = el('div', 'fl-drift');
    w.appendChild(el('div', 'fl-asking', 'Comparing…'));
    body.appendChild(w);
    ask('fleet/drift?ids=' + ids.join(',')).then(function (x) {
      clear(w);
      var rows = arr(x && x.rows);
      var none = rows.filter(function (r) { return !r.drift; });
      rows.filter(function (r) { return r.drift; }).forEach(function (r) { w.appendChild(driftCard(r)); });
      if (none.length) {
        var n = el('div', 'fl-drift-none');
        n.appendChild(el('span', 'muted small', 'Follow no template'));
        none.forEach(function (r) { n.appendChild(data('span', 'fl-chip', r.name)); });
        w.appendChild(n);
      }
      explainWhatWasDrawn(w);
    }).catch(function (e) { clear(w); w.appendChild(el('p', 'ct-bad', String((e && e.message) || e))); });
  }, [{words: 'Close', close: true}], 'fl-box');
}
function driftCard(r) {
  var d = r.drift, a = agentById(r.id) || {name: r.name, platform: 'linux'};
  var c = el('div', 'fl-dcard ' + d.state);
  var h = el('div', 'fl-dcard-h');
  h.appendChild(avatar(r.name, 'small h-' + (d.state === 'matches' ? 'ok' : d.state === 'differs' ? 'warn' : 'idle')));
  var w = el('div', 'fl-dcard-w');
  w.appendChild(data('b', '', r.name));
  var sub = el('span', 'muted small');
  sub.appendChild(el('span', '', d.template.via === 'group' ? 'follows, through its group, the template' : 'follows the template'));
  sub.appendChild(noI18n(document.createTextNode(' ')));
  var tt = tplByRef(d.template.ref);
  sub.appendChild(tt && tt.builtin ? el('b', '', d.template.title) : data('b', '', d.template.title));
  if (d.template.group) { sub.appendChild(noI18n(document.createTextNode(' · '))); sub.appendChild(data('span', '', d.template.group)); }
  w.appendChild(sub);
  h.appendChild(w);
  h.appendChild(el('span', 'tag ' + (d.state === 'matches' ? 'ok' : d.state === 'differs' ? 'warn' : 'dim'),
    d.state === 'matches' ? 'matches' : d.state === 'differs' ? 'drifted' : d.state === 'other' ? 'other platform' : 'not asked yet'));
  /* 1.0.214: asked again and compared in place - the window stays open */
  if (MANAGE) {
    var rb = cmdButton('Ask and compare', 'refresh', 'small fl-dcard-re');
    explain(rb, 'Ask this agent for its policy now and compare it again - after you pasted the commands on the server.');
    rb.onclick = function () {
      recheck([r.id], rb).then(function () { return ask('fleet/drift?ids=' + encodeURIComponent(r.id)); }).then(function (x) {
        var nr = arr(x && x.rows)[0];
        if (nr && nr.drift && c.parentNode) {
          var nc = driftCard(nr);
          c.parentNode.replaceChild(nc, c);
          explainWhatWasDrawn(nc);
          toast(nr.drift.state === 'matches' ? tr('it matches its template now') : tr('compared again'), nr.drift.state === 'matches' ? 'good' : '');
        }
      }).catch(oops);
    };
    h.appendChild(rb);
  }
  c.appendChild(h);
  if (d.state === 'unknown') c.appendChild(el('p', 'muted small', 'The agent has not said its policy yet - Ask now.'));
  if (d.state === 'other') c.appendChild(el('p', 'muted small', 'The template is for another platform than the agent runs on.'));
  if (d.state !== 'differs') return c;
  var diff = el('div', 'fl-diff');
  arr(d.missing).forEach(function (l) { var x = el('div', 'fl-diff-l add'); x.appendChild(data('span', 'fl-diff-mk', '+')); x.appendChild(data('code', '', l)); diff.appendChild(x); });
  arr(d.extra).forEach(function (l) { var x = el('div', 'fl-diff-l del'); x.appendChild(data('span', 'fl-diff-mk', '−')); x.appendChild(data('code', '', l)); diff.appendChild(x); });
  c.appendChild(diff);
  var leg = el('div', 'fl-diff-leg');
  leg.appendChild(el('span', 'add', 'missing on the server'));
  leg.appendChild(el('span', 'del', 'on the server besides the template'));
  c.appendChild(leg);
  /* 1.0.213: only what is missing, as commands to paste on the server as they are */
  if (arr(d.missing).length) c.appendChild(cmdBlock(d.missing, a.platform === 'windows', 'missing on the server', synoAg(a) ? 'syno' : haAg(a)));
  /* to make it match: the template written on the server (root) */
  var tb = el('div', 'fl-dcard-a');
  var cp = cmdButton('Copy the lines to make it match', 'copy', 'small');
  cp.onclick = function () {
    Promise.all([ask('fleet/template?ref=' + encodeURIComponent(d.template.ref)),
      ask('fleet/addon?id=' + encodeURIComponent(r.id)).catch(function () { return {}; })]).then(function (both) {
      var x = both[0];
      var text = String((x && x.template && x.template.text) || '');
      /* its add-on with it (1.0.210): the lines only this server needs */
      var ad = ((both[1] || {}).check || {}).addon;
      if (ad && arr(ad.lines).length) text += (text && text.slice(-1) !== '\n' ? '\n' : '') + '# only on ' + r.name + ' (acme fleet add-on ' + ad.n + ')\n' + ad.lines.join('\n') + '\n';
      var win = a.platform === 'windows';
      copyText(win ? text : 'sudo acme-agent policy apply - <<\'EOF\'\n' + text + (text.slice(-1) === '\n' ? '' : '\n') + 'EOF\n', cp, 'on the clipboard');
    }).catch(oops);
  };
  explain(cp, a.platform === 'windows' ? 'The template’s policy file - save it on the server and apply it in an elevated prompt: acme-agent policy apply FILE.'
    : 'One block to paste into a root shell on the server: acme-agent policy apply checks it and writes it in place of the policy there.');
  tb.appendChild(cp);
  c.appendChild(tb);
  return c;
}

/* ---- all of an agent's policy as commands (1.0.214) ------------------------------------------ */
/** Every line the agent's policy should hold - its template's and its add-on's, merged - copied
    at once as commands and shown in a window, each line told where it comes from. */
function policyCmds(a, btn) {
  ask('fleet/policy_of?id=' + encodeURIComponent(a.id)).then(function (x) {
    var p = x.policy || {};
    var lines = arr(p.lines), miss = arr(p.missing);
    var win = p.platform === 'windows' || a.platform === 'windows';
    /* 1.0.217: what the server lacks is copied when it lacks something - else all of it */
    var first = miss.length ? miss : lines;
    if (first.length) copyText(linesCommands(first, win, haAg(a) || haAg(p)).join('\n') + '\n', btn, 'on the clipboard');
    var nt = lines.filter(function (l) { return l.from !== 'addon'; }).length;
    modal(tr('The policy of') + ' ' + a.name, function (body) {
      var w = el('div', 'fl-pc');
      var hero = el('div', 'fl-pc-hero');
      var tile = function (n, words, sub, tone, ic) {
        var t = el('div', 'fl-pc-tile ' + tone);
        var i = el('span', 'fl-pc-ic');
        i.appendChild(icon(ic, 16));
        t.appendChild(i);
        var tw = el('div', '');
        tw.appendChild(data('b', '', String(n)));
        tw.appendChild(el('span', '', words));
        if (sub) tw.appendChild(data('span', 'muted small', sub));
        t.appendChild(tw);
        hero.appendChild(t);
      };
      tile(nt, 'from its template', p.template ? p.template + (p.group ? ' · ' + p.group : '') : '', 'tpl', 'shield');
      tile(lines.length - nt, 'from its add-on', '', 'own', 'list');
      tile(lines.length, 'in all', '', 'all', 'copy');
      tile(miss.length, 'missing on the server', p.state === 'unknown' ? tr('not asked yet') : '', miss.length ? 'miss' : 'all', miss.length ? 'flag' : 'check');
      w.appendChild(hero);
      if (!lines.length) {
        w.appendChild(el('p', 'fl-pc-none', 'Neither a template nor an add-on gives this server any line yet.'));
      } else {
        if (miss.length) {
          w.appendChild(el('p', 'fl-pc-lead', 'What the server lacks is already on the clipboard - pasted there, its policy matches; then Ask and compare.'));
          w.appendChild(cmdBlock(miss, win, 'missing on the server', synoAg(a) || synoAg(p) ? 'syno' : haAg(a) || haAg(p)));
          var all = el('details', 'fl-pc-all');
          all.appendChild(el('summary', '', tr('All of its policy') + ' (' + lines.length + ')'));
          all.appendChild(cmdBlock(lines, win, 'its template and its add-on', synoAg(a) || synoAg(p) ? 'syno' : haAg(a) || haAg(p)));
          w.appendChild(all);
        } else {
          w.appendChild(el('p', 'fl-pc-lead', p.state === 'matches' ? 'The server has every line already. All of its policy is on the clipboard - for a new server, say.'
            : 'Already on the clipboard. Pasted on the server they give its policy every line it should have - a line it has already stays as it is.'));
          w.appendChild(cmdBlock(lines, win, 'its template and its add-on', synoAg(a) || synoAg(p) ? 'syno' : haAg(a) || haAg(p)));
        }
      }
      body.appendChild(w);
    }, [{words: 'Close', close: true}], 'fl-pc-box');
  }).catch(function (e) { toast(e.message || String(e), 'bad'); });
}

/* ---- policy lines as commands for the server's command line (1.0.213) ------------------------ */
/** A policy line (as the agent writes it) made the command that adds it: `allow file DIR
    owner=U:G mode=M` → `acme-agent allow file DIR --owner U:G --mode M`; the rest as it is. */
function sudoOn() { try { return localStorage.getItem('acme.pb.sudo') !== '0'; } catch (e) { return true; } }
function lineCommand(line, win, bare) {
  var l = String(line || '').trim();
  if (l === 'audit chain') l = 'audit on';   /* 1.0.290: the policy's line - the command is audit on */
  var m = /^allow file (.+?) owner=(\S+) mode=(\S+)$/.exec(l);
  if (m) l = 'allow file ' + m[1] + ' --owner ' + m[2] + ' --mode ' + m[3];
  return (win || bare || !sudoOn() ? '' : 'sudo ') + 'acme-agent ' + l;
}
function linesCommands(lines, win, bare) { return arr(lines).map(function (x) { return lineCommand(typeof x === 'string' ? x : x.line, win, bare); }); }
/* 1.0.224: an agent in Home Assistant - its lines go in the app's panel or HA's terminal */
function haAg(a) {
  a = a || {};
  return a.ha === true || a.platform === 'homeassistant' || a.kind === 'homeassistant' || a.kind === 'agent_homeassistant' || synoAg(a);
}
/* 1.0.281: a Synology NAS - its lines go in its window in DSM */
function synoAg(a) {
  a = a || {};
  return a.syno === true || a.platform === 'synology' || a.kind === 'synology' || a.kind === 'agent_synology';
}
function haNote(a) {
  if (window.ACME_AGENTS && window.ACME_AGENTS.haWhere) return window.ACME_AGENTS.haWhere('small', synoAg(a));
  return el('p', 'small muted', 'Paste the lines in the acme agent app’s panel - Policy, Commands - or run them in Home Assistant’s terminal (after /config/acme-agent setup there).');
}
/** The commands that add the lines - shown, copied all at once or one by one. */
function cmdBlock(lines, win, title, ha) {
  var cmds = [];
  var box = el('div', 'fl-cmds');
  var h = el('div', 'fl-cmds-h');
  var hi = el('span', 'fl-cmds-ic');
  hi.appendChild(icon('copy', 14));
  h.appendChild(hi);
  var hw = el('div', 'fl-cmds-w');
  /* 1.0.290: a NAS's window or HA's panel takes them as they are - no sudo there */
  hw.appendChild(el('b', '', win ? 'Commands for an elevated prompt on the server' : (ha === 'syno' ? 'Commands for the agent’s window in DSM' : ha ? 'Commands for Home Assistant' : 'Commands for the server’s shell')));
  hw.appendChild(el('span', 'muted small', cnt(arr(lines).length, 'line', 'lines') + ' · ' + tr(title || 'missing on the server')));
  h.appendChild(hw);
  if (!win && !ha) {
    /* the same choice as the policy builder's: with sudo or as root */
    var su = el('label', 'fl-cmds-sudo');
    var sc = el('input', '');
    sc.type = 'checkbox';
    sc.checked = sudoOn();
    sc.onchange = function () { try { localStorage.setItem('acme.pb.sudo', sc.checked ? '1' : '0'); } catch (e) { /* not kept */ } paintCmds(); };
    su.appendChild(sc);
    su.appendChild(data('span', 'mono', 'sudo'));
    h.appendChild(su);
  }
  var all = cmdButton(lines.length === 1 ? 'Copy the command' : 'Copy all the commands', 'copy', 'small primary');
  all.onclick = function () { copyText(cmds.join('\n') + '\n', all, 'on the clipboard'); };
  explain(all, 'Paste them on the server as they are: each adds its line to the policy there; then Ask now and the drift is gone.');
  h.appendChild(all);
  box.appendChild(h);
  var list = el('div', 'fl-cmds-l');
  var paintCmds = function () {
  clear(list);
  cmds = linesCommands(lines, win, !!ha);
  cmds.forEach(function (c, i) {
    var row = el('div', 'fl-cmds-r');
    var code = noI18n(el('code', ''));
    code.textContent = c;
    row.appendChild(code);
    var src = arr(lines)[i];
    if (src && src.from === 'addon') {
      var ac = el('span', 'fl-cmds-from', 'add-on');
      explain(ac, 'Only on this server: from its add-on');
      row.appendChild(ac);
    }
    var b = iconButton('copy', tr('Copy the command'));
    b.classList.add('fl-cmds-one');
    b.onclick = function () { copyText(c + '\n', b, 'on the clipboard'); };
    row.appendChild(b);
    list.appendChild(row);
  });
  };
  paintCmds();
  box.appendChild(list);
  if (ha && !win) box.appendChild(haNote({syno: ha === 'syno'}));
  return box;
}

/* ---- a group's own template, its check; each agent's add-on (1.0.210) ------------------------ */
/** Policy lines as the agent reads them, painted, each with a mark: + to add, − to take out, ·
    kept - and, for a line some members lack, who. */
function lineList(lines, mark, cls) {
  var box = el('div', 'fl-ll ' + (cls || ''));
  var C = window.ACME_POLICY_CORE;
  arr(lines).forEach(function (x) {
    var l = typeof x === 'string' ? x : x.line;
    var row = el('div', 'fl-ll-r ' + (cls || ''));
    row.appendChild(data('span', 'fl-ll-mk', mark || '·'));
    var code = noI18n(el('code', ''));
    if (C && C.paintWords) C.paintWords(code, l); else code.textContent = l;
    row.appendChild(code);
    if (x && x.lacking && x.lacking.length) {
      var lk = el('span', 'fl-ll-who');
      lk.appendChild(el('span', '', 'lacking on'));
      x.lacking.forEach(function (n) { lk.appendChild(data('span', 'fl-chip', n)); });
      row.appendChild(lk);
    }
    box.appendChild(row);
  });
  return box;
}
function gtSection(title, n, tone, ic, sub) {
  var s = el('section', 'fl-gt-sec ' + tone);
  var h = el('div', 'fl-gt-sec-h');
  var b = el('span', 'fl-gt-ic');
  b.appendChild(icon(ic, 15));
  h.appendChild(b);
  var w = el('div', 'fl-gt-sec-w');
  w.appendChild(el('b', '', title));
  if (sub) w.appendChild(el('span', 'muted small', sub));
  h.appendChild(w);
  h.appendChild(data('span', 'fl-gt-n', String(n)));
  s.appendChild(h);
  return s;
}
function gtMembers(c) {
  var m = el('div', 'fl-gt-mem');
  arr(c.used).forEach(function (n) {
    var x = el('span', 'fl-gt-m ok');
    x.appendChild(avatar(n, 'tiny h-ok'));
    x.appendChild(data('span', '', n));
    m.appendChild(x);
  });
  arr(c.unknown).forEach(function (n) {
    var x = el('span', 'fl-gt-m idle');
    x.appendChild(avatar(n, 'tiny h-idle'));
    x.appendChild(data('span', '', n));
    explain(x, 'acme has not heard its policy yet - Ask now - so it is left out.');
    m.appendChild(x);
  });
  arr(c.other).forEach(function (n) {
    var x = el('span', 'fl-gt-m warn');
    x.appendChild(avatar(n, 'tiny h-warn'));
    x.appendChild(data('span', '', n));
    explain(x, 'Another platform than most of the group - left out.');
    m.appendChild(x);
  });
  return m;
}
function gtBanner(tone, ic, title, words) {
  var b = el('div', 'fl-gt-ban ' + tone);
  var i = el('span', 'fl-gt-ban-ic');
  i.appendChild(icon(ic, 20));
  b.appendChild(i);
  var w = el('div', '');
  w.appendChild(el('b', '', title));
  if (words) w.appendChild(typeof words === 'string' ? el('p', '', words) : words);
  b.appendChild(w);
  return b;
}
/** The group's template made from its members: first shown, then saved and given to the group. */
function groupTplDialog(g) {
  var F = {title: ''};
  modal(tr('Group template') + ' - ' + g.name, function (body) {
    var w = el('div', 'fl-gt');
    w.appendChild(el('div', 'fl-asking', 'Reading what the members allow…'));
    body.appendChild(w);
    var t0 = modalTicket();
    ask('fleet/group_common?id=' + encodeURIComponent(g.id)).then(function (x) {
      if (!modalStill(t0)) return;
      var c = x.common || {};
      clear(w);
      var hero = el('div', 'fl-gt-hero');
      var big = el('div', 'fl-gt-big');
      big.appendChild(data('b', '', String(arr(c.lines).length)));
      big.appendChild(el('span', '', 'lines every member allows alike'));
      hero.appendChild(big);
      var hw = el('div', 'fl-gt-hw');
      hw.appendChild(el('span', 'fl-k', 'Read from'));
      hw.appendChild(gtMembers(c));
      var pl = el('span', 'fl-gt-plat');
      pl.appendChild(icon(kindIcon(c.platform), 13));
      pl.appendChild(el('span', '', kindWords(c.platform)));
      hw.appendChild(pl);
      hero.appendChild(hw);
      w.appendChild(hero);
      if (!arr(c.used).length) {
        w.appendChild(gtBanner('warn', 'flag', 'No member has said its policy yet', 'Ask the group now, then come back.'));
        return;
      }
      if (!arr(c.lines).length) {
        w.appendChild(gtBanner('warn', 'flag', 'The members allow nothing alike', 'Their policies have no line in common - a template of the group would be empty.'));
        return;
      }
      var own = arr(V.d && V.d.templates).filter(function (t) { return t.group === g.id; })[0];
      if (own) w.appendChild(gtBanner('info', 'info', 'The group has its template already',
        tr('Saving makes a new version of') + ' ' + own.title + ' - ' + tr('to only bring it up to date, use Check.')));
      var tl = el('label', 'fl-field');
      tl.appendChild(el('span', 'fl-k', 'Name of the template'));
      var ti = el('input', '');
      ti.type = 'text';
      ti.maxLength = 80;
      ti.value = own ? own.title : tr('Group') + ' ' + g.name;
      F.title = ti.value;
      ti.oninput = function () { F.title = ti.value; };
      tl.appendChild(ti);
      w.appendChild(tl);
      var sec = gtSection('The lines of the template', arr(c.lines).length, 'keep', 'shield', 'every member allows each of them');
      sec.appendChild(lineList(c.lines, '·', 'keep'));
      w.appendChild(sec);
      var foot = el('p', 'muted small fl-gt-foot', 'What only some members allow stays theirs: each agent’s add-on keeps it, on top of the template.');
      w.appendChild(foot);
      explainWhatWasDrawn(w);
    }).catch(function (e) { clear(w); w.appendChild(el('p', 'ct-bad', String((e && e.message) || e))); });
  }, [
    {words: 'Cancel', close: true},
    {words: 'Save the template', cls: 'primary', icon: 'save', noConfirm: true, go: function (b) {
      busy(b, true);
      ask('fleet/group_template', {id: g.id, title: F.title}).then(function (x) {
        toast(tr('the group template is saved') + ' (v' + ((x.template || {}).n || 1) + ')', 'good');
        closeModal();
        again();
      }).catch(oops).then(function () { busy(b, false); });
    }}
  ], 'fl-box');
}
/** Check, and Check and update: the group's template against what its members allow alike now -
    the dialog stays open and is drawn again with what it found. */
function tplCheckDialog(ref) {
  var S = {drop: false, last: null};
  var draw2 = function (w, x, done) {
    clear(w);
    S.last = x;
    var t = x.template || {}, grp = x.group || {};
    var top = el('div', 'fl-gt-hero slim');
    var tw = el('div', 'fl-gt-hw');
    var nm = el('div', 'fl-gt-t');
    nm.appendChild(icon('shield', 15));
    nm.appendChild(data('b', '', t.title || ''));
    if (t.n) nm.appendChild(data('span', 'fl-chip mono', 'v' + t.n));
    nm.appendChild(el('span', 'muted', 'against the group'));
    nm.appendChild(data('b', '', grp.name || ''));
    tw.appendChild(nm);
    tw.appendChild(gtMembers(x));
    top.appendChild(tw);
    w.appendChild(top);
    if (done) {
      w.appendChild(done.changed ? gtBanner('ok', 'check', 'The template is brought up to date',
        tr('added') + ': ' + arr(done.added).length + (arr(done.taken).length ? ' · ' + tr('taken out') + ': ' + done.taken.length : '') + ' · v' + ((done.template || {}).n || ''))
        : gtBanner('ok', 'check', 'Nothing to change', 'The template is what the members allow alike.'));
    }
    if (x.state === 'unknown') {
      w.appendChild(gtBanner('warn', 'flag', 'No member has said its policy yet', 'Ask the group now, then check again.'));
      return;
    }
    if (x.state === 'matches' && !done) w.appendChild(gtBanner('ok', 'check', 'Up to date', 'Every member allows each line of the template, and they allow nothing else alike.'));
    if (arr(x.added).length) {
      var a = gtSection('New on every member', x.added.length, 'add', 'add', 'Check and update adds them to the template');
      a.appendChild(lineList(x.added, '+', 'add'));
      w.appendChild(a);
    }
    if (arr(x.gone).length) {
      var g2 = gtSection('Not on every member any more', x.gone.length, 'del', 'flag', 'kept in the template unless you take them out below');
      g2.appendChild(lineList(x.gone, '−', 'del'));
      /* 1.0.213: or put them back on the servers that lack them - the commands for each */
      var lack = {};
      arr(x.gone).forEach(function (y) { arr(y.lacking).forEach(function (n) { (lack[n] = lack[n] || []).push(y.line); }); });
      Object.keys(lack).sort().forEach(function (n) {
        var ag = arr((V.d || {}).agents).filter(function (q) { return q.name === n; })[0] || {};
        var cb = cmdBlock(lack[n], ag.platform === 'windows', 'missing on the server', synoAg(ag) ? 'syno' : haAg(ag));
        var who = el('div', 'fl-cmds-who');
        who.appendChild(avatar(n, 'tiny h-warn'));
        who.appendChild(el('span', '', 'to put back on'));
        who.appendChild(data('b', '', n));
        cb.insertBefore(who, cb.firstChild);
        g2.appendChild(cb);
      });
      var dl = el('label', 'fl-gt-drop');
      var dc = el('input', '');
      dc.type = 'checkbox';
      dc.checked = S.drop;
      dc.onchange = function () { S.drop = dc.checked; };
      dl.appendChild(dc);
      dl.appendChild(el('span', '', 'Take these out of the template when updating'));
      g2.appendChild(dl);
      w.appendChild(g2);
    }
    if (x.kept) {
      var k = el('p', 'muted small fl-gt-foot');
      k.appendChild(data('b', '', String(x.kept)));
      k.appendChild(el('span', '', ' lines of the template are on every member.'));
      w.appendChild(k);
    }
    explainWhatWasDrawn(w);
  };
  var W = null;
  var load = function (b, done) {
    if (b) busy(b, true);
    var t0 = modalTicket();
    return ask('fleet/template_check?ref=' + encodeURIComponent(ref)).then(function (x) {
      if (modalStill(t0)) draw2(W, x.check || {}, done);
    }).catch(function (e) { if (modalStill(t0)) { clear(W); W.appendChild(el('p', 'ct-bad', String((e && e.message) || e))); } })
      .then(function () { if (b) busy(b, false); });
  };
  modal(tr('Check the group template'), function (body) {
    W = el('div', 'fl-gt');
    W.appendChild(el('div', 'fl-asking', 'Comparing with the members…'));
    body.appendChild(W);
    load();
  }, [
    {words: 'Close', close: true},
    {words: 'Check again', icon: 'refresh', noConfirm: true, go: function (b) { load(b); }},
    FULL ? {words: 'Check and update', cls: 'primary', icon: 'save', noConfirm: true, go: function (b) {
      busy(b, true);
      ask('fleet/template_update', {ref: ref, drop: S.drop}).then(function (x) {
        var c = x.check || {};
        toast(c.changed ? tr('the group template is brought up to date') : tr('nothing to change'), 'good');
        S.drop = false;
        return load(null, c).then(function () { if (c.changed) pane(true); });
      }).catch(oops).then(function () { busy(b, false); });
    }} : null
  ], 'fl-box');
}
/** An agent's add-on: what only this server needs, on top of its template (its own or its
    group's) - checked against its policy, brought up to date, or written by hand. */
function addonDialog(a) {
  var S = {drop: false, edit: false, text: ''};
  var W = null;
  var draw2 = function (x, done) {
    clear(W);
    var t = x.template;
    var top = el('div', 'fl-gt-hero slim');
    var tw = el('div', 'fl-gt-hw');
    var nm = el('div', 'fl-gt-t');
    nm.appendChild(avatar(a.name, 'tiny h-' + (a.health || 'idle')));
    nm.appendChild(data('b', '', a.name));
    tw.appendChild(nm);
    var stack = el('div', 'fl-ao-stack');
    var l1 = el('div', 'fl-ao-layer base');
    l1.appendChild(icon('shield', 14));
    if (t) {
      l1.appendChild(el('span', '', t.via === 'group' ? 'template of its group' : 'its template'));
      l1.appendChild(data('b', '', t.title));
      if (t.group) l1.appendChild(data('span', 'muted', '· ' + t.group));
    } else l1.appendChild(el('span', 'muted', 'no template - the add-on is its whole policy'));
    stack.appendChild(l1);
    var l2 = el('div', 'fl-ao-layer own' + (x.addon ? '' : ' none'));
    l2.appendChild(icon('list', 14));
    l2.appendChild(el('span', '', 'its add-on'));
    if (x.addon) {
      l2.appendChild(el('b', '', cnt(x.addon.lines.length, 'line', 'lines')));
      l2.appendChild(data('span', 'fl-chip mono', 'v' + x.addon.n));
    } else l2.appendChild(el('span', 'muted', 'none yet'));
    stack.appendChild(l2);
    tw.appendChild(stack);
    top.appendChild(tw);
    W.appendChild(top);
    if (done) W.appendChild(done.changed ? gtBanner('ok', 'check', 'The add-on is brought up to date',
      tr('added') + ': ' + arr(done.took).length + (arr(done.taken).length ? ' · ' + tr('taken out') + ': ' + done.taken.length : ''))
      : gtBanner('ok', 'check', 'Nothing to change', 'The add-on holds what only this server allows.'));
    if (S.edit) {
      var ed = el('div', 'fl-ao-edit');
      ed.appendChild(el('span', 'fl-k', 'The lines of the add-on, as in a policy file'));
      var ta = el('textarea', 'mono');
      ta.rows = 9;
      ta.spellcheck = false;
      ta.value = S.text;
      ta.oninput = function () { S.text = ta.value; };
      ed.appendChild(ta);
      ed.appendChild(el('p', 'muted small', 'Nothing in it: no add-on. acme never sends a policy - root writes it on the server.'));
      W.appendChild(ed);
      setTimeout(function () { try { ta.focus(); } catch (e) { /* no focus */ } }, 30);
      return;
    }
    if (x.state === 'unknown') {
      W.appendChild(gtBanner('warn', 'flag', 'The agent has not said its policy yet', 'Ask it now, then check again.'));
    } else if (x.state === 'matches' && !done) {
      W.appendChild(gtBanner('ok', 'check', 'Up to date', 'Everything the server allows besides its template is in its add-on.'));
    }
    if (arr(x.added).length) {
      var s1 = gtSection('Only on this server, not kept yet', x.added.length, 'add', 'add', 'Check and update adds them to its add-on');
      s1.appendChild(lineList(x.added, '+', 'add'));
      W.appendChild(s1);
    }
    if (arr(x.gone).length) {
      var s2 = gtSection('In the add-on, not on the server any more', x.gone.length, 'del', 'flag', 'kept unless you take them out below');
      s2.appendChild(lineList(x.gone, '−', 'del'));
      var dl = el('label', 'fl-gt-drop');
      var dc = el('input', '');
      dc.type = 'checkbox';
      dc.checked = S.drop;
      dc.onchange = function () { S.drop = dc.checked; };
      dl.appendChild(dc);
      dl.appendChild(el('span', '', 'Take these out of the add-on when updating'));
      s2.appendChild(dl);
      W.appendChild(s2);
    }
    if (x.addon && arr(x.addon.lines).length) {
      var s3 = gtSection('Its add-on', x.addon.lines.length, 'keep', 'list', x.addon.by ? tr('saved by') + ' ' + x.addon.by : '');
      s3.appendChild(lineList(x.addon.lines, '·', 'keep'));
      W.appendChild(s3);
    }
    if (arr(x.missing).length) {
      var s4 = gtSection('Of the template, missing on the server', x.missing.length, 'info', 'info', 'its drift - the add-on does not change it');
      s4.appendChild(lineList(x.missing, '!', 'info'));
      W.appendChild(s4);
    }
    explainWhatWasDrawn(W);
  };
  var load = function (b, done) {
    if (b) busy(b, true);
    var t0 = modalTicket();
    return ask('fleet/addon?id=' + encodeURIComponent(a.id)).then(function (x) {
      if (!modalStill(t0)) return;
      S.last = x.check || {};
      S.text = arr((S.last.addon || {}).lines).join('\n') + (S.last.addon ? '\n' : '');
      draw2(S.last, done);
    }).catch(function (e) { if (modalStill(t0)) { clear(W); W.appendChild(el('p', 'ct-bad', String((e && e.message) || e))); } })
      .then(function () { if (b) busy(b, false); });
  };
  modal(tr('Add-on of') + ' ' + a.name, function (body) {
    W = el('div', 'fl-gt');
    W.appendChild(el('div', 'fl-asking', 'Comparing with its policy…'));
    body.appendChild(W);
    load();
  }, [
    FULL ? {words: 'Write it by hand', icon: 'edit', noConfirm: true, go: function (b) {
      S.edit = !S.edit;
      setButtonIcon(b, S.edit ? 'undo' : 'edit', S.edit ? tr('Back to the check') : tr('Write it by hand'));
      draw2(S.last || {});
      var sv = document.querySelector('#modal-foot .fl-ao-save');
      if (sv) sv.hidden = !S.edit;
    }} : null,
    {spacer: true},
    {words: 'Close', close: true},
    {words: 'Check again', icon: 'refresh', noConfirm: true, go: function (b) { S.edit = false; load(b); }},
    FULL ? {words: 'Save the add-on', icon: 'save', cls: 'fl-ao-save', noConfirm: true, go: function (b) {
      busy(b, true);
      ask('fleet/addon_save', {id: a.id, text: S.text}).then(function () {
        toast(tr('the add-on is saved'), 'good');
        S.edit = false;
        var sv = document.querySelector('#modal-foot .fl-ao-save');
        if (sv) sv.hidden = true;
        return load().then(function () { pane(true); });
      }).catch(oops).then(function () { busy(b, false); });
    }} : null,
    FULL ? {words: 'Check and update', cls: 'primary', icon: 'save', noConfirm: true, go: function (b) {
      busy(b, true);
      ask('fleet/addon_update', {id: a.id, drop: S.drop}).then(function (x) {
        var c = x.check || {};
        toast(c.changed ? tr('the add-on is brought up to date') : tr('nothing to change'), 'good');
        S.drop = false;
        S.edit = false;
        return load(null, c).then(function () { if (c.changed) pane(true); });
      }).catch(oops).then(function () { busy(b, false); });
    }} : null
  ], 'fl-box');
  var sv0 = document.querySelector('#modal-foot .fl-ao-save');
  if (sv0) sv0.hidden = true;
}

/* ---- templates ------------------------------------------------------------------------------- */
/* 1.0.147: the lines shown and copied as they are in the policy file, or as the commands that
   write them on the server (acme-agent allow ..., no sudo) - one choice for every card, kept */
try { V.tplAs = localStorage.getItem('acme.fleet.tplAs') === 'commands' ? 'commands' : 'policy'; } catch (e) { V.tplAs = 'policy'; }
function asCmds(lines, platform) {
  var C = window.ACME_POLICY_CORE;
  return C && C.asCommands ? C.asCommands(lines, platform === 'windows', false) : arr(lines).map(function (l) { return 'acme-agent ' + l; });
}
function drawTemplates(body, d) {
  var top = el('div', 'fl-bar fl-tpl-top');
  top.appendChild(el('span', 'muted small', 'A template is a whole policy for one kind of server. New template… opens the policy builder and keeps what is clicked together there as your own. acme never sends a policy: root writes it on the server.'));
  var tools = el('div', 'fl-tpl-tools');
  var seg = el('div', 'seg fl-tpl-as');
  seg.setAttribute('role', 'group');
  seg.setAttribute('aria-label', tr('Show the lines as'));
  [['policy', 'Policy lines'], ['commands', 'acme-agent commands']].forEach(function (o) {
    var b = el('button', V.tplAs === o[0] ? 'on' : '', o[1]);
    b.type = 'button';
    b.setAttribute('aria-pressed', V.tplAs === o[0] ? 'true' : 'false');
    b.onclick = function () {
      if (V.tplAs === o[0]) return;
      V.tplAs = o[0];
      try { localStorage.setItem('acme.fleet.tplAs', V.tplAs); } catch (e) { /* not kept */ }
      clear(body);
      drawTemplates(body, d);
    };
    seg.appendChild(b);
  });
  explain(seg, 'Policy lines are the policy file as it is. acme-agent commands are the same entries as commands for a root shell on the server (an elevated prompt on Windows) - each adds to what is allowed there. Copy copies what is shown.');
  tools.appendChild(seg);
  if (FULL) {
    var nb = cmdButton('New template…', 'add', 'small primary');
    nb.onclick = function () { tplBuild(null); };
    tools.appendChild(nb);
  }
  top.appendChild(tools);
  body.appendChild(top);
  [['linux', 'Linux'], ['windows', 'Windows']].forEach(function (p) {
    var ts = arr(d.templates).filter(function (t) { return t.platform === p[0]; });
    if (!ts.length) return;
    var h = el('h3', 'fl-h3');
    h.appendChild(icon(p[0] === 'windows' ? 'windows' : 'terminal', 15));
    h.appendChild(el('span', '', p[1]));
    body.appendChild(h);
    var g = el('div', 'fl-tpls');
    ts.forEach(function (t) { g.appendChild(tplCard(t)); });
    body.appendChild(g);
  });
}
function tplCard(t) {
  var c = el('div', 'fl-tpl' + (t.builtin ? '' : ' own'));
  var h = el('div', 'fl-tpl-h');
  h.appendChild(data('span', 'fl-tpl-ic', String(t.title).replace(/[^A-Za-z0-9]/g, '').slice(0, 2).toUpperCase()));
  var w = el('div', 'fl-tpl-w');
  w.appendChild(t.builtin ? el('b', '', t.title) : data('b', '', t.title));
  var sub = el('span', 'muted small');
  sub.appendChild(el('span', '', t.builtin ? 'built-in' : 'yours'));
  if (!t.builtin && t.n) sub.appendChild(data('span', '', ' · v' + t.n));
  if (!t.builtin && t.by) sub.appendChild(data('span', '', ' · ' + t.by));
  w.appendChild(sub);
  h.appendChild(w);
  if (t.used) h.appendChild(el('span', 'tag info', cnt(t.used, 'agent', 'agents')));
  c.appendChild(h);
  var tg = t.group ? groupById(t.group) : null;
  if (tg) {
    var gl = el('div', 'fl-tpl-grp c-' + (tg.color || 'blue'));
    gl.appendChild(icon('people', 13));
    gl.appendChild(el('span', '', 'made from the group'));
    gl.appendChild(data('b', '', tg.name));
    c.appendChild(gl);
  }
  if (t.note) c.appendChild(t.builtin ? el('p', 'fl-tpl-note', t.note) : data('p', 'fl-tpl-note', t.note));
  var cmds = V.tplAs === 'commands';
  var shown = cmds ? asCmds(t.lines, t.platform) : arr(t.lines);
  var pre = el('div', 'fl-tpl-lines k-code' + (cmds ? ' cmds' : ''));
  /* every line, coloured as the shell reads it and wrapped under itself between words - nothing
     cut off (1.0.148) */
  var C = window.ACME_POLICY_CORE;
  shown.forEach(function (l) {
    var x = noI18n(el('code', ''));
    if (C && C.paintWords && !/^\s*#/.test(l)) C.paintWords(x, l); else x.textContent = l;
    pre.appendChild(x);
  });
  c.appendChild(pre);
  var a = el('div', 'fl-tpl-a');
  var cp = cmdButton('Copy', 'copy', 'small');
  if (cmds) explain(cp, 'Copies the lines as acme-agent commands, one entry a command.');
  cp.onclick = function () {
    ask('fleet/template?ref=' + encodeURIComponent(t.ref)).then(function (x) {
      var text = String(x.template.text || '');
      copyText(cmds ? asCmds(text.split('\n'), t.platform).join('\n') + '\n' : text, cp, 'on the clipboard');
    }).catch(oops);
  };
  a.appendChild(cp);
  var ob = cmdButton('Open in the builder…', 'shield', 'small');
  ob.onclick = function () { openInBuilder(t); };
  a.appendChild(ob);
  if (tg) {
    var ck = cmdButton('Check', 'check', 'small');
    ck.onclick = function () { tplCheckDialog(t.ref); };
    a.appendChild(ck);
  }
  if (FULL && !t.builtin) {
    var eb = cmdButton('Edit…', 'edit', 'small');
    eb.onclick = function () { tplBuild(t); };
    a.appendChild(eb);
  }
  if (FULL && !t.builtin) {
    var del = cmdButton('Delete', 'trash', 'small');
    del.onclick = function () {
      modalSure(tr('Delete the template') + ' ' + t.title + '? ' + tr('The agents and groups that follow it then follow none.'), function () {
        ask('fleet/template_delete', {ref: t.ref}).then(function () { toast(tr('the template is deleted'), 'good'); again(); }).catch(oops);
      }, 'Delete');
    };
    a.appendChild(del);
  }
  c.appendChild(a);
  return c;
}
/** A template of your own made or changed in the policy builder (1.0.148): the builder with no
    agent - its sections, its checks, its output - saved as a fleet template (template_save). */
function tplBuild(t) {
  if (!window.ACME_POLICY_BUILDER) { toast(tr('the policy builder is not on this page'), 'bad'); return; }
  var go = function (T) {
    window.ACME_POLICY_BUILDER.open({id: 0, name: ''}, {template: T, over: false, fleetDone: function () { again(); }});
  };
  if (!t) { go({platform: 'linux'}); return; }
  ask('fleet/template?ref=' + encodeURIComponent(t.ref)).then(function (x) {
    var T = x.template || {};
    go({ref: t.ref, platform: T.platform || t.platform, title: T.title || t.title, note: T.note || '', state: T.state || null, text: T.text || ''});
  }).catch(oops);
}
/** The builder needs an agent of the template's platform (its checks are the agent's own). */
function openInBuilder(t) {
  var ags = arr(V.d && V.d.agents).filter(function (a) { return a.platform === t.platform && a.joined; });
  if (!ags.length) ags = arr(V.d && V.d.agents).filter(function (a) { return a.platform === t.platform; });
  if (!ags.length) { toast(tr('the builder needs an agent of that platform'), 'bad'); return; }
  var go = function (a) {
    ask('fleet/template?ref=' + encodeURIComponent(t.ref)).then(function (x) {
      if (!window.ACME_POLICY_BUILDER) { toast(tr('the policy builder is not on this page'), 'bad'); return; }
      window.ACME_POLICY_BUILDER.open({id: a.id, name: a.name}, {fleetTemplate: x.template, over: false, fleetDone: function () { again(); }});
    }).catch(oops);
  };
  if (ags.length === 1) { go(ags[0]); return; }
  var F = {a: ags[0]};
  modal('Open in the builder', function (body) {
    body.appendChild(el('p', 'small muted', 'The builder checks the policy as the agent of a server checks it: choose the agent it is designed with (its policy is compared, nothing is sent).'));
    var l = el('label', 'fl-field');
    l.appendChild(el('span', 'fl-k', 'Agent'));
    var s = el('select', '');
    noI18n(s);
    ags.forEach(function (a, i) { var o = el('option', '', a.name); o.value = String(i); s.appendChild(o); });
    s.onchange = function () { F.a = ags[Number(s.value)]; };
    l.appendChild(s);
    body.appendChild(l);
  }, [{words: 'Cancel', close: true}, {words: 'Open', cls: 'primary', icon: 'shield', go: function () { closeModal(); go(F.a); }}], true);
}

/* ---- updates: the versions and the rings ------------------------------------------------------ */
function drawUpdates(body, d) {
  var grid = el('div', 'fl-upd');
  var vc = el('div', 'fl-card');
  var vh = el('div', 'fl-card-h');
  vh.appendChild(icon('chart', 16));
  vh.appendChild(el('b', '', 'Versions of the agents'));
  vc.appendChild(vh);
  vc.appendChild(versionChart(d.versions, d.offered, false));
  if (!d.signed) vc.appendChild(el('p', 'fl-note warn', 'This acme has no signed package of the agent (a source tree): agents are updated by hand, or by a release of acme.'));
  grid.appendChild(vc);
  var rc = el('div', 'fl-card');
  var rh = el('div', 'fl-card-h');
  rh.appendChild(icon('up', 16));
  rh.appendChild(el('b', '', 'An update in rings'));
  rc.appendChild(rh);
  if (d.rollout) drawRollout(rc, d.rollout); else drawRolloutForm(rc, d);
  grid.appendChild(rc);
  body.appendChild(grid);
}
function drawRollout(c, r) {
  var steps = [['canary', 'Canary ring'], ['waiting', 'Wait'], ['rest', 'The rest'], ['done', 'Done']];
  var order = {canary: 0, waiting: 1, held: 1, rest: 2, done: 3, stopped: -1};
  var at = order[r.phase] !== undefined ? order[r.phase] : 0;
  var st = el('ol', 'fl-steps');
  steps.forEach(function (s, i) {
    var li = el('li', 'fl-step' + (r.phase === 'stopped' ? '' : i < at || r.phase === 'done' ? ' done' : i === at ? ' now' + (r.phase === 'held' ? ' held' : '') : ''));
    li.appendChild(data('span', 'fl-step-n', i < at || r.phase === 'done' ? '✓' : String(i + 1)));
    li.appendChild(el('span', '', s[1]));
    st.appendChild(li);
  });
  c.appendChild(st);
  var say = el('p', 'fl-note ' + (r.phase === 'held' ? 'warn' : r.phase === 'stopped' ? 'bad' : 'info'));
  var words = {canary: 'The canary ring is being updated.', waiting: 'The canary ring is updated: the rest follows after the wait, when it is healthy.',
    held: 'Held: the canary ring is not healthy.', rest: 'The rest of the agents is being updated.', done: 'The rollout is done.', stopped: 'The rollout was stopped.'}[r.phase] || r.phase;
  say.appendChild(el('span', '', words));
  if (r.phase === 'waiting' && r.next_at) { say.appendChild(noI18n(document.createTextNode(' '))); say.appendChild(el('span', '', tr('The rest at') + ' ' + stamp(r.next_at))); }
  if (r.phase === 'held' && r.held) { say.appendChild(noI18n(document.createTextNode(' '))); say.appendChild(data('span', '', r.held)); }
  c.appendChild(say);
  var meta = el('div', 'fl-ro-meta');
  meta.appendChild(el('span', '', 'Update to'));
  meta.appendChild(data('b', 'mono', ' ' + r.version + ' '));
  meta.appendChild(el('span', 'muted', tr('started') + ' ' + ago(r.at)));
  meta.appendChild(data('span', 'muted', ' · ' + r.by));
  c.appendChild(meta);
  var res = r.results || {};
  [['canary', 'Canary ring'], ['rest', 'The rest']].forEach(function (k) {
    if (!arr(r[k[0]]).length) return;
    c.appendChild(el('h4', 'fl-h4', k[1]));
    var l = el('div', 'fl-ro-list');
    arr(r[k[0]]).forEach(function (x) {
      var o = res[String(x.id)];
      var p = el('span', 'fl-ro-a ' + (o ? (o.ok ? 'ok' : 'bad') : 'wait'));
      p.appendChild(avatar(x.name, 'small'));
      p.appendChild(data('span', '', x.name));
      p.appendChild(data('span', 'fl-ro-mk', o ? (o.ok ? '✓' : '✕') : '…'));
      if (o && o.said) explain(p, o.said);
      l.appendChild(p);
    });
    c.appendChild(l);
  });
  if (arr(r.skipped).length) {
    c.appendChild(el('h4', 'fl-h4', 'Not updated'));
    var sk = el('div', 'fl-ro-skip');
    arr(r.skipped).forEach(function (x) { var p = el('div', ''); p.appendChild(data('b', '', x.name)); p.appendChild(data('span', 'muted small', ' - ' + x.why)); sk.appendChild(p); });
    c.appendChild(sk);
  }
  if (FULL) {
    var a = el('div', 'fl-ro-a-bar');
    if (r.phase === 'waiting' || r.phase === 'held') {
      var go = cmdButton(r.phase === 'held' ? 'Go on anyway' : 'Go on now', 'next', 'small primary');
      go.onclick = function () { roStep('continue', go); };
      a.appendChild(go);
    }
    if (['canary', 'waiting', 'held', 'rest'].indexOf(r.phase) >= 0) {
      var sp = cmdButton('Stop', 'cancel', 'small');
      sp.onclick = function () { modalSure('Stop the rollout? The agents updated stay updated; no other is updated.', function () { roStep('stop', sp); }, 'Stop'); };
      a.appendChild(sp);
    }
    if (r.phase === 'done' || r.phase === 'stopped') {
      var fg = cmdButton('Start another', 'refresh', 'small');
      fg.onclick = function () { roStep('forget', fg); };
      a.appendChild(fg);
    }
    c.appendChild(a);
  }
}
function roStep(what, b) {
  busy(b, true);
  ask('fleet/rollout_step', {'do': what}).then(function () { again(); }).catch(oops).then(function () { busy(b, false); });
}
function drawRolloutForm(c, d) {
  c.appendChild(el('p', 'small muted', 'The canary ring is updated first; the rest follows after the wait - and only when every canary agent answers with the new version. Only agents whose policy says allow self-update are updated, each checking the signature itself.'));
  var F = V.roForm = V.roForm || {canary: (arr(d.groups).filter(function (g) { return g.canary; })[0] || {}).id || '', wait: 60, healthy: true};
  var f = el('div', 'fl-form');
  var l1 = el('label', 'fl-field');
  l1.appendChild(el('span', 'fl-k', 'Canary ring'));
  var s = el('select', '');
  var o0 = el('option', '', '5 % of the agents (at least one)');
  o0.value = '';
  s.appendChild(o0);
  arr(d.groups).forEach(function (g) { var o = data('option', '', g.name + (g.canary ? ' ★' : '')); o.value = g.id; if (g.id === F.canary) o.selected = true; s.appendChild(o); });
  s.onchange = function () { F.canary = s.value; plan(); };
  l1.appendChild(s);
  f.appendChild(l1);
  var l2 = el('label', 'fl-field');
  l2.appendChild(el('span', 'fl-k', 'Then wait (minutes)'));
  var wi = el('input', '');
  wi.type = 'number';
  wi.min = '0';
  wi.max = '10080';
  wi.value = String(F.wait);
  wi.oninput = function () { F.wait = Number(wi.value || 0); };
  l2.appendChild(wi);
  f.appendChild(l2);
  var hc = el('label', 'fl-check');
  var hi = el('input', '');
  hi.type = 'checkbox';
  hi.checked = F.healthy;
  hi.onchange = function () { F.healthy = hi.checked; };
  hc.appendChild(hi);
  hc.appendChild(el('span', '', 'Go on only when the canary ring is healthy'));
  f.appendChild(hc);
  c.appendChild(f);
  var pv = el('div', 'fl-plan');
  c.appendChild(pv);
  var plan = function () {
    clear(pv);
    pv.appendChild(el('span', 'muted small', 'Asking who would be updated…'));
    ask('fleet/rollout_plan?canary=' + encodeURIComponent(F.canary || '')).then(function (p) {
      V.plan = p;
      clear(pv);
      [['canary', 'Canary ring', 'violet'], ['rest', 'Then the rest', 'info']].forEach(function (k) {
        var row = el('div', 'fl-plan-r');
        row.appendChild(el('span', 'tag ' + k[2], k[1]));
        if (!arr(p[k[0]]).length) row.appendChild(el('span', 'muted small', 'nobody'));
        arr(p[k[0]]).slice(0, 12).forEach(function (x) { row.appendChild(data('span', 'fl-chip', x.name)); });
        if (arr(p[k[0]]).length > 12) row.appendChild(data('span', 'fl-chip', '+' + (p[k[0]].length - 12)));
        pv.appendChild(row);
      });
      if (arr(p.skipped).length) {
        var sk = el('details', 'fl-plan-skip');
        var su = el('summary', '');
        su.appendChild(el('span', '', 'Not updated'));
        su.appendChild(data('span', '', ' (' + p.skipped.length + ')'));
        sk.appendChild(su);
        arr(p.skipped).forEach(function (x) { var r = el('div', 'small'); r.appendChild(data('b', '', x.name)); r.appendChild(data('span', 'muted', ' - ' + x.why)); sk.appendChild(r); });
        pv.appendChild(sk);
      }
    }).catch(function (e) { clear(pv); pv.appendChild(el('p', 'ct-bad small', String((e && e.message) || e))); });
  };
  plan();
  if (FULL) {
    var a = el('div', 'fl-ro-a-bar');
    var go = cmdButton('Start the rollout', 'up', 'primary small');
    go.onclick = function () {
      var p = V.plan || {};
      if (!arr(p.canary).length && !arr(p.rest).length) { toast(tr('no agent can be updated now'), 'bad'); return; }
      modalSure('Start the rollout? ' + arr(p.canary).length + ' now, ' + arr(p.rest).length + ' after the wait.', function () {
        busy(go, true);
        ask('fleet/rollout', {canary: F.canary, wait: F.wait, healthy: F.healthy}, 60).then(function () {
          toast(tr('the rollout is started'), 'good');
          again();
        }).catch(oops).then(function () { busy(go, false); });
      }, 'Start');
    };
    a.appendChild(go);
    c.appendChild(a);
  } else c.appendChild(el('p', 'muted small', 'A full administrator starts a rollout.'));
}

/* ---- not managed: what discovery found, by risk, and its take-over -------------------------- */
function loadUnmanaged() {
  V.um = 'asking';
  ask('fleet/unmanaged').then(function (x) {
    V.um = arr(x && x.rows);
    if (V.tab === 'unmanaged' && $('fl-root')) { liveFill($('fl-root'), draw, false); explainWhatWasDrawn($('fl-root')); }
  }).catch(function (e) { V.um = {error: String((e && e.message) || e)}; if ($('fl-root')) liveFill($('fl-root'), draw, false); });
}
function drawUnmanaged(body) {
  var top = el('div', 'fl-bar');
  top.appendChild(el('span', 'muted small', 'What the last discovery on each server found that acme does not manage, the most urgent first. Take over makes the certificate in acme with the same names and a deployment to the same place through the agent - with a preview first.'));
  top.appendChild(el('span', 'spacer'));
  var rb = cmdButton('Again', 'refresh', 'small');
  rb.onclick = function () { V.um = null; loadUnmanaged(); };
  top.appendChild(rb);
  body.appendChild(top);
  if (V.um === null || V.um === 'asking') { body.appendChild(el('div', 'fl-asking', 'Asking…')); return; }
  if (V.um && V.um.error) { body.appendChild(el('p', 'ct-bad', V.um.error)); return; }
  if (!V.um.length) {
    var e = el('div', 'fl-empty');
    e.appendChild(icon('check', 30));
    e.appendChild(el('b', '', 'Nothing found that acme does not manage'));
    e.appendChild(el('p', 'muted', 'Discovery runs on a server whose policy says allow discover - from the agent’s card, Found on this server.'));
    body.appendChild(e);
    return;
  }
  var counts = {};
  V.um.forEach(function (r) { counts[r.risk] = (counts[r.risk] || 0) + 1; });
  var sum = el('div', 'fl-risks');
  ['expired', 'critical', 'high', 'medium', 'self-signed', 'low', 'unknown'].forEach(function (k) {
    if (!counts[k]) return;
    var p = el('span', 'fl-risk ' + riskTone(k));
    p.appendChild(data('b', '', String(counts[k])));
    p.appendChild(el('span', '', riskWords(k)));
    sum.appendChild(p);
  });
  body.appendChild(sum);
  var list = el('div', 'fl-um');
  V.um.forEach(function (r) { list.appendChild(umRow(r)); });
  body.appendChild(list);
}
function umRow(r) {
  var c = el('div', 'fl-um-r ' + riskTone(r.risk));
  var rk = el('div', 'fl-um-risk');
  rk.appendChild(el('span', 'tag ' + riskTone(r.risk), riskWords(r.risk)));
  rk.appendChild(el('span', 'fl-um-days', r.days === null || r.days === undefined ? '–' : (r.days < 0 ? cnt(-r.days, 'day ago', 'days ago') : cnt(r.days, 'day left', 'days left'))));
  c.appendChild(rk);
  var w = el('div', 'fl-um-w');
  var n = el('div', 'fl-um-n');
  n.appendChild(data('b', '', r.names[0] || r.cn || r.subject || r.thumbprint));
  if (r.names.length > 1) n.appendChild(data('span', 'fl-chip', '+' + (r.names.length - 1)));
  w.appendChild(n);
  var where = el('div', 'fl-um-where');
  where.appendChild(icon('terminal', 12));
  where.appendChild(data('span', '', r.target));
  if (r.kind_title) { where.appendChild(noI18n(document.createTextNode(' · '))); where.appendChild(data('span', '', r.kind_title)); }
  if (r.where) { where.appendChild(noI18n(document.createTextNode(' · '))); where.appendChild(data('span', 'mono', r.where)); }
  w.appendChild(where);
  if (r.issuer) w.appendChild(data('div', 'fl-um-iss muted small', r.issuer));
  c.appendChild(w);
  var a = el('div', 'fl-um-a');
  if (r.can_take && MANAGE) {
    var tb = cmdButton('Take over…', 'import', 'small primary');
    tb.onclick = function () { takeover(r); };
    a.appendChild(tb);
  } else if (r.taken) {
    /* taken over and not deployed yet (hunt w9): Take over… again made a second certificate,
       deployed to the same files */
    var tk = el('span', 'small fl-um-taken');
    tk.appendChild(el('span', '', 'taken over'));
    tk.appendChild(noI18n(document.createTextNode(' ')));
    tk.appendChild(data('b', '', r.taken));
    explain(tk, 'acme manages it now: the certificate is deployed to the same files there at its next deployment - then it is no longer listed here.');
    a.appendChild(tk);
  } else if (!r.can_take) {
    var why = el('span', 'muted small', r.service ? 'make its deployment by hand' : 'a file of no service');
    explain(why, 'acme takes over a certificate a service found uses: it knows where to put the new one. This one is not one it can place by itself - Import… or a deployment by hand, from the agent’s card.');
    a.appendChild(why);
  }
  var h = window.ACME_AGENTS && window.ACME_AGENTS.hands && window.ACME_AGENTS.hands();
  if (r.watch && h && h.newTest && MANAGE) {
    var wb = cmdButton('Watch it', 'eye', 'small');
    wb.onclick = function () {
      h.newTest(r.watch.kind, {config: {host: r.watch.host, port: r.watch.port, sni: r.watch.sni}, name: (r.watch.sni || r.target) + ' ' + r.watch.port}, function () { });
    };
    a.appendChild(wb);
  }
  c.appendChild(a);
  return c;
}
function takeover(r) {
  var F = {target: r.target_id, service: r.service, name: '', issuer: '', names: r.names.slice(), auto_renew: true, issue_now: false};
  var P = {p: null};
  modal('Take over ' + (r.names[0] || r.cn), function (body) {
    var w = el('div', 'fl-to');
    body.appendChild(w);
    var paint = function () {
      clear(w);
      var p = P.p;
      if (!p) { w.appendChild(el('div', 'fl-asking', 'Working out what happens…')); return; }
      if (p.error) { w.appendChild(el('p', 'ct-bad', p.error)); return; }
      var grid = el('div', 'fl-to-g');
      /* left: what is made */
      var L = el('div', 'fl-to-l');
      var found = el('div', 'fl-to-found ' + riskTone(p.found.risk));
      found.appendChild(el('span', 'tag ' + riskTone(p.found.risk), riskWords(p.found.risk)));
      var fw = el('div', '');
      fw.appendChild(el('span', 'fl-k', 'Found on the server'));
      var fl = el('div', 'small');
      fl.appendChild(data('b', '', p.target));
      fl.appendChild(data('span', 'muted', ' · ' + p.where));
      fw.appendChild(fl);
      if (p.found.issuer) fw.appendChild(data('div', 'muted small', p.found.issuer));
      found.appendChild(fw);
      L.appendChild(found);
      var f = el('div', 'fl-form');
      var nl = el('label', 'fl-field');
      nl.appendChild(el('span', 'fl-k', 'The certificate in acme'));
      var ni = el('input', '');
      ni.type = 'text';
      ni.value = F.name || p.cert.name;
      ni.oninput = function () { F.name = ni.value; };
      nl.appendChild(ni);
      f.appendChild(nl);
      var nml = el('label', 'fl-field');
      nml.appendChild(el('span', 'fl-k', 'Its names (one a line)'));
      var nt = el('textarea', 'mono');
      nt.rows = Math.min(6, Math.max(2, p.cert.names.length));
      nt.value = p.cert.names.join('\n');
      nt.onchange = function () { F.names = nt.value.split(/\s+/).filter(Boolean); refreshPreview(); };
      nml.appendChild(nt);
      f.appendChild(nml);
      var sl = el('label', 'fl-field');
      sl.appendChild(el('span', 'fl-k', 'Issued from'));
      var ss = el('select', '');
      noI18n(ss);
      if (!arr(p.sources).length) { var oo = el('option', '', '-'); oo.value = ''; ss.appendChild(oo); }
      arr(p.sources).forEach(function (s) { var o = el('option', '', s); o.value = s; if (s === (F.issuer || p.cert.issuer)) o.selected = true; ss.appendChild(o); });
      /* hunt w9: the preview asked again - "What happens" said the source chosen first, and
         whether the source issues for these names */
      ss.onchange = function () { F.issuer = ss.value; refreshPreview(); };
      sl.appendChild(ss);
      f.appendChild(sl);
      var ar = el('label', 'fl-check');
      var ari = el('input', '');
      ari.type = 'checkbox';
      ari.checked = F.auto_renew;
      ari.onchange = function () { F.auto_renew = ari.checked; };
      ar.appendChild(ari);
      ar.appendChild(el('span', '', 'Renewed by itself'));
      f.appendChild(ar);
      var nw = el('label', 'fl-check' + (p.allowed ? '' : ' off'));
      var nwi = el('input', '');
      nwi.type = 'checkbox';
      nwi.disabled = !p.allowed;
      nwi.checked = p.allowed && F.issue_now;
      nwi.onchange = function () { F.issue_now = nwi.checked; };
      nw.appendChild(nwi);
      nw.appendChild(el('span', '', p.allowed ? 'Issue and deploy it now' : 'Issue and deploy it now - once the policy allows it'));
      f.appendChild(nw);
      L.appendChild(f);
      grid.appendChild(L);
      /* right: what happens, and the lines of the policy */
      var Rr = el('div', 'fl-to-r');
      Rr.appendChild(el('span', 'fl-k', 'What happens'));
      var ol = el('ol', 'fl-to-steps');
      arr(p.steps).forEach(function (s) {
        var li = el('li', 'fl-to-s ' + s[0]);
        li.appendChild(icon({cert: 'lock', deploy: 'out', file: 'save', cmd: 'terminal', ok: 'check', wait: 'flag', bad: 'ban'}[s[0]] || 'info', 13));
        li.appendChild(s[0] === 'file' || s[0] === 'cmd' ? data('code', '', s[1]) : el('span', '', s[1]));
        ol.appendChild(li);
      });
      Rr.appendChild(ol);
      /* the source does not issue for these names: said, and Take over not offered (it was,
         and the daemon refused it) */
      if (p.refused) Rr.appendChild(data('p', 'fl-note bad fl-to-refused', p.refused));
      var tb = $('modal-foot') && $('modal-foot').querySelector('.btn.primary');
      if (tb) tb.disabled = !!p.refused;
      Rr.appendChild(el('span', 'fl-k', 'What the agent’s policy needs'));
      var its = el('div', 'fl-to-items');
      if (!p.policy_known) its.appendChild(el('p', 'muted small', 'The agent has not said its policy yet - Ask now on its card.'));
      arr(p.items).forEach(function (it) {
        var row = el('div', 'fl-to-it ' + (it.ok ? 'ok' : it.ok === false ? 'bad' : 'dim'));
        row.appendChild(data('span', 'fl-to-mk', it.ok ? '✓' : it.ok === false ? '✕' : '?'));
        row.appendChild(data('code', '', it.allow));
        its.appendChild(row);
      });
      Rr.appendChild(its);
      if (p.block) {
        var cb = el('div', 'fl-cmd');
        cb.appendChild(data('pre', 'mono', p.block));
        var cp = cmdButton('Copy', 'copy', 'small');
        cp.onclick = function () { copyText(p.block, cp, 'on the clipboard'); };
        cb.appendChild(cp);
        Rr.appendChild(cb);
        if (haAg(agentById(r.target_id)) || haAg(p)) {
          Rr.appendChild(haNote(synoAg(agentById(r.target_id)) || synoAg(p) ? {syno: true} : {}));
          Rr.appendChild(el('p', 'small muted', 'Then Ask now on the agent’s card: the take-over can issue at once.'));
        } else Rr.appendChild(el('p', 'small muted', 'Run these on the server (as root), then Ask now on the agent’s card: the take-over can issue at once.'));
      } else if (p.allowed) Rr.appendChild(el('p', 'fl-note ok', 'The agent’s policy allows all of it.'));
      grid.appendChild(Rr);
      w.appendChild(grid);
    };
    var refreshPreview = function () {
      ask('fleet/takeover_preview', {target: F.target, service: F.service, names: F.names, issuer: F.issuer || undefined}).then(function (x) {
        P.p = x.preview;
        if (!F.issuer) F.issuer = P.p.cert.issuer;
        paint();
        explainWhatWasDrawn(w);
      }).catch(function (e) { P.p = {error: String((e && e.message) || e)}; paint(); });
    };
    paint();
    refreshPreview();
  }, [{words: 'Cancel', close: true}, {words: 'Take over', cls: 'primary', icon: 'import', noConfirm: true, go: function (b) {
    if (!P.p || P.p.error || P.p.refused) return;
    busy(b, true);
    ask('fleet/takeover', {target: F.target, service: F.service, names: F.names, name: F.name || P.p.cert.name, issuer: F.issuer || P.p.cert.issuer,
      auto_renew: F.auto_renew, issue_now: !!(F.issue_now && P.p.allowed), confirm: true}, 90).then(function (x) {
      toast(tr('taken over') + ': ' + x.name, 'good');
      closeModal();
      V.um = null;
      loadUnmanaged();
      again();
      if (x.job_id) follow(x.job_id);
    }).catch(oops).then(function () { busy(b, false); });
  }}], 'fl-box wide');
}

window.ACME_EXTRA_PANES = window.ACME_EXTRA_PANES || {};
window.ACME_EXTRA_PANES.fleet = function () { pane(false); };
window.ACME_FLEET = {pane: pane, ring: ring, versionChart: versionChart};
}());
