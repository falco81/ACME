/* core.js - what every page of acme is drawn with.
   Taken from isemon's dashboard, function for function where it could be: the
   same elements, the same popups, the same panel that says what a thing does,
   the same tables and the same pager - so that the two look and behave alike. */
'use strict';
function $(id) { return document.getElementById(id); }

/** An element holding a name or a value rather than words of the page's
    own: never translated, whatever language the page is in. (1.10.155) */
/* The word after a number, in the page's language (1.0.80): the number and its word in two
   nodes of their own were never one text a translation could make agree ("3 testů"). */
function nWord(n, words) {
  var s = String(n) + ' ' + words, t = null;
  try { t = typeof i18nText === 'function' ? i18nText(s) : null; } catch (e) { t = null; }
  return String(t || s).replace(/^\S+\s*/, '');
}
function noI18n(node) {
  if (node && node.setAttribute) node.setAttribute('data-no-i18n', '');
  return node;
}

/** A value that may be words acme itself wrote (a note "made on the first start", "command
    line" as who did it, the description of a seeded source): in the page's language when the
    language has exactly these words, else as it is - a name never matches. (1.0.77) */
function known(v) {
  try {
    if (v && typeof I18N !== 'undefined' && I18N.exact && typeof i18nFold === 'function') {
      var t = I18N.exact.get(i18nFold(String(v)));
      if (t) return t;
      /* a sentence acme wrote with a name in it (1.0.78: "what web01 serves (made from its
         deployment)") - by a pattern; a word or two is a name, never translated */
      if (/\S+\s+\S+\s+\S+\s+\S+/.test(String(v)) && typeof i18nText === 'function') {
        var p = i18nText(String(v));
        if (p) return p;
      }
    }
  } catch (e) { /* as it is */ }
  return v;
}

/** What a version of a module covers (its version_label), in the page's language - the
    product and version names in it stay as they are; the plain version of a module that
    says nothing fits any version. Data for a node marked noI18n. */
function versionWords(v) {
  v = v || {};
  if (v.version_label) return known(String(v.version_label));
  return v.version ? '' : known('any version');
}

function el(kind, cls, text) {
  var node = document.createElement(kind);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  if (typeof viewLock === 'function') viewLock(node);
  while (node && node.firstChild) node.removeChild(node.firstChild);
  /* ...and it forgets what it had drawn. `sameAsDrawn` remembers the last
     answer drawn into a host so an identical one is not redrawn; a host
     that has since been EMPTIED and given a placeholder still remembered
     the old answer, so when the same answer came back it was "already
     drawn" and the placeholder stayed - a door card stuck on "Counting…"
     until the numbers happened to change. */
  if (node) node._drew = undefined;
}

/* ---- time, said the way a person reads it ------------------------------
   One format, written out rather than left to the browser: dd-mm-yyyy and a
   24-hour clock, the same on every machine that opens this page. The browser's
   own idea of a date is whatever its language happens to be - 09/23 in one
   place, 23/09 in the next, and an afternoon written as 05:49 PM - and a
   column of times that means something different depending on who is looking
   at it is worse than no column at all. The date is on every one of them,
   today's included: the only question these columns are ever asked is WHEN,
   and a bare clock time cannot answer it a day later or across midnight. */
function pad2(n) { return (n < 10 ? '0' : '') + n; }
function dayWords(d) {
  return pad2(d.getDate()) + '-' + pad2(d.getMonth() + 1) + '-' + d.getFullYear();
}
function clockWords(d, seconds) {
  return pad2(d.getHours()) + ':' + pad2(d.getMinutes())
    + (seconds === false ? '' : ':' + pad2(d.getSeconds()));
}
function stamp(ts) {
  if (!ts) return '–';
  var d = new Date(ts * 1000);
  return dayWords(d) + ' ' + clockWords(d);
}
function shortStamp(ts) { return stamp(ts); }
/** The same moment with the date in its own dimmer piece, for a table cell:
    the day is the part that repeats down a column and the time is the part
    being read, so they are not given the same weight. */
function stampCell(ts, cls) {
  var td = el('td', cls || '');
  if (!ts) { td.textContent = '\u2013'; return td; }
  var d = new Date(ts * 1000);
  /* The row's own moment, written on the cell that says it. Anything else
     in the row - an address in a column nothing knew about when it was
     drawn - can then be asked what it was called THEN rather than now,
     which on an address handed out by DHCP is a different machine. */
  td.dataset.ts = String(Math.round(ts));
  td.appendChild(el('span', 'day', dayWords(d) + ' '));
  td.appendChild(el('span', '', clockWords(d)));
  return td;
}
function ago(ts) {
  if (!ts) return 'never';
  var s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 90) return s + ' s ago';
  if (s < 5400) return Math.round(s / 60) + ' min ago';
  if (s < 172800) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' days ago';
}
function span(s) {
  s = Math.max(0, Math.round(s || 0));
  /* Every part cut off rather than rounded, exactly as the command line's
     own human_span does it. Rounding the smaller half of a span is how
     "5 h 60 min" happens, and how the same number comes out differently
     here and in `isemon --status`, which is worse than either. */
  if (s < 60) return s + ' s';
  if (s < 3600) return Math.floor(s / 60) + ' min';
  if (s < 86400) return Math.floor(s / 3600) + ' h ' + Math.floor((s % 3600) / 60) + ' min';
  /* One day is a day, not "1 days" - here and on the command line. */
  var days = Math.floor(s / 86400);
  return (days === 1 ? '1 day ' : days + ' days ') + Math.floor((s % 86400) / 3600) + ' h';
}
/* Numbers as the page's language writes them (1.10.168): in Czech
   `404 327` and `45,8 GB` - written the English way, a Czech reader took the
   comma for a decimal point and `404,327` for four hundred and four. One way
   per language whatever the browser is set to, as the dates are; the tables
   read them back with `shownNumber`. */
function numLang() {
  return (typeof I18N !== 'undefined' && I18N.on && I18N.code) ? I18N.code : 'en-US';
}
var NUM_FMT = {lang: null, dec: '.'};
function numDecimal() {
  var lang = numLang();
  if (NUM_FMT.lang !== lang) {
    var said = '.';
    try { said = (1.5).toLocaleString(lang).replace(/[0-9]/g, '').charAt(0) || '.'; }
    catch (e) { said = '.'; }
    NUM_FMT = {lang: lang, dec: said === ',' ? ',' : '.'};
  }
  return NUM_FMT.dec;
}
/** A number read back off the page, written either way. */
function shownNumber(text) {
  var t = String(text === null || text === undefined ? '' : text);
  t = numDecimal() === ',' ? t.replace(/[\s\u00a0\u202f]/g, '').replace(',', '.')
    : t.replace(/[\s,\u00a0\u202f]/g, '');
  return parseFloat(t);
}
function bytes(n) {
  n = Number(n || 0);
  var units = ['B', 'kB', 'MB', 'GB', 'TB'], i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  var said = i === 0 ? n.toFixed(0) : n.toFixed(1);
  if (numDecimal() === ',') said = said.replace('.', ',');
  return said + ' ' + units[i];
}
/* One grouping whatever the browser is set to, as the dates are: the
   browser's own gave 1’234’567 in one place and 1.2 MB beside it, and the
   tables sorted those by their first group. (1.10.160) */
function num(n) {
  var lang = numLang();
  try { return Number(n || 0).toLocaleString(lang); }
  catch (e) { return Number(n || 0).toLocaleString('en-US'); }
}

/* Text to the clipboard (1.0.46): the browser's own way where the page is
   secure, the old one where not; said either way, and the element it came
   from flashes green. */
function copyText(text, node, words) {
  text = String(text || '');
  if (!text) return;
  function done() {
    try { window.getSelection().removeAllRanges(); } catch (e) { }
    if (node) {
      node.classList.add('copied');
      setTimeout(function () { node.classList.remove('copied'); }, 1200);
    }
    toast(words || 'copied', 'good');
  }
  function old() {
    var t = document.createElement('textarea');
    t.value = text; t.setAttribute('readonly', '');
    t.style.position = 'fixed'; t.style.opacity = '0';
    document.body.appendChild(t); t.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { }
    t.remove();
    if (ok) done(); else toast('it could not be copied', 'bad');
  }
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, old);
  else old();
}
/* A node that copies `text` when clicked, and says so as it is pointed at. */
function copyOnClick(node, text, words) {
  node.classList.add('copyable');
  node.title = 'Click to copy';
  node.setAttribute('role', 'button');
  node.tabIndex = 0;
  node.onclick = function (ev) { ev.stopPropagation(); copyText(text, node, words); };
  node.onkeydown = function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); node.onclick(ev); } };
  return node;
}

function toast(words, kind) {
  var node = $('toast');
  /* A page without one - the sign-in page (1.0.127) - gets one. */
  if (!node) {
    node = el('div', 'toast');
    node.id = 'toast';
    node.setAttribute('role', 'status');
    document.body.appendChild(node);
  }
  /* Said to a screen reader as well (1.0.143): the pages' own toast was no live region, so
     "saved", "refused: ..." were never heard; a refusal at once, the rest when it is quiet. */
  if (node.getAttribute('role') !== 'status') node.setAttribute('role', 'status');
  node.setAttribute('aria-live', kind === 'bad' ? 'assertive' : 'polite');
  node.setAttribute('aria-atomic', 'true');
  node.textContent = words;
  /* Over a popup: above its buttons, never over them (1.0.96: "Close" was under the
     refusal) - at the bottom of the window otherwise. */
  var pop = $('modal'), foot = $('modal-foot');
  var top = pop && !pop.hidden && foot && foot.getBoundingClientRect ? foot.getBoundingClientRect().top : 0;
  node.style.bottom = top > 0 && top < window.innerHeight ? Math.max(26, Math.round(window.innerHeight - top + 10)) + 'px' : '';
  node.className = 'toast show' + (kind ? ' ' + kind : '');
  clearTimeout(node._away);
  node._away = setTimeout(function () { node.className = 'toast' + (kind ? ' ' + kind : ''); },
                          kind === 'bad' ? 6500 : 3200);
}
/* The page's toast a live region from the start (1.0.143), before it first says anything: a
   region made live with its first words is not heard by every screen reader. */
(function () {
  var node = typeof document !== 'undefined' && document.getElementById('toast');
  if (!node) return;
  node.setAttribute('role', 'status');
  node.setAttribute('aria-live', 'polite');
  node.setAttribute('aria-atomic', 'true');
})();
/** A toast taken away at once (1.0.93): "choose the target" stayed over the footer after
    the target was chosen. */
function toastAway() {
  var node = $('toast');
  if (!node) return;
  clearTimeout(node._away);
  node.className = 'toast';
}
/* Only the newest answer of a list is drawn (1.0.57): a slow answer to the
   last filter landed after the fast one to the new filter and drew rows that
   did not match what was asked. An older one ends as "stopped". */
var LATEST = {};
function apiLatest(key, what, body) {
  var n = LATEST[key] = (LATEST[key] || 0) + 1;
  return api(what, body).then(function (d) {
    if (LATEST[key] !== n) { var e = new Error('superseded'); e.stopped = true; throw e; }
    return d;
  });
}
function oops(e) {
  if (e && e.stopped) return;           /* somebody stopped it: not a fault */
  /* An account that must set its own password first: every page answers
     "change your password first" - said once, by its own form (1.0.103). */
  if (typeof ME === 'object' && ME && ME.must_change && e && e.status === 403) return;
  /* An upgrade restarting the API, nginx or PHP (1.0.120): expected - its band says so, not a
     red toast on every pane. A refusal of the daemon's own is still said. */
  if (e && (e.upgrading || e.unreachable) && typeof upgradeExpected === 'function'
      && upgradeExpected()) return;
  toast(String(e && e.message || e), 'bad');
}

function busy(button, on) {
  if (!button) return;
  button.disabled = !!on;
  button.classList.toggle('busy', !!on);
}

/* ---- the popup ---------------------------------------------------------- */
var MODAL_CLOSE = null;
/* A popup that holds what is not kept yet asks before it goes (1.0.95): Close, its x and
   Escape. modalLeaveGuard(fn) - fn(go) returns true when it asked (and calls go on yes). */
var MODAL_LEAVE = null;
/* The opening of the popup something was typed into (1.0.96) - 0: nothing typed */
var MODAL_TYPED = 0;
function modalLeaveGuard(fn) { MODAL_LEAVE = {gen: MODAL_GEN, fn: fn}; }
/* Which opening of the popup is the current one. Every open and every close
   is a new number, and anything that put up a placeholder and then went to
   ask the daemon holds the number it got; when the answer comes back, it is
   drawn only if that number is still the current one. Without this an
   answer arriving late - press address A, close it, press address B - drew
   A's story over B's, or reopened a popup somebody had just closed. */
var MODAL_GEN = 0;
function modalTicket() { return MODAL_GEN; }
function modalStill(ticket) { return ticket === MODAL_GEN && !$('modal').hidden; }

/* A box with only a placeholder is named by it for a screen reader (1.0.48): the search boxes,
   the passwords of a download, the pickers had no name of their own. */
function labelsFromPlaceholders(root) {
  try {
    Array.prototype.forEach.call((root || document).querySelectorAll('input[placeholder], textarea[placeholder]'), function (x) {
      if (x.getAttribute('aria-label') || x.getAttribute('aria-labelledby')) return;
      if (x.id && document.querySelector('label[for="' + x.id + '"]')) return;
      if (x.closest && x.closest('label')) return;
      x.setAttribute('aria-label', x.getAttribute('placeholder'));
    });
  } catch (e) { }
}
document.addEventListener('DOMContentLoaded', function () { labelsFromPlaceholders(document); });
/* ...and a box drawn later, outside a popup (1.0.143): the panes' and the tabs' own boxes (the
   proxy's "Try it", a team's search) had no name at all. */
function labelsFromPlaceholdersIn(n) {
  if (!n || n.nodeType !== 1) return;
  if (n.matches && n.matches('input[placeholder], textarea[placeholder]')) labelsFromPlaceholders(n.parentNode || n);
  else if (n.querySelector && n.querySelector('input[placeholder], textarea[placeholder]')) labelsFromPlaceholders(n);
}
/* The popup is a dialog named by its title (1.0.143): a screen reader read it as part of the
   page behind it, without its name. Every popup open, the one on top. */
function modalAria() {
  var box = $('modal-box');
  if (!box) return;
  box.setAttribute('role', 'dialog');
  box.setAttribute('aria-modal', 'true');
  if ($('modal-title')) box.setAttribute('aria-labelledby', 'modal-title');
}
/* The arrow keys along a row of tabs (1.0.143): role="tab" tells a screen reader to use them,
   and on the main tabs and most of the others they did nothing. Left and right,
   Home and End move the focus to a tab; Enter or Space opens it, as before. A row of tabs that
   handles its own keys (the fleet's) is left to it. */
document.addEventListener('keydown', function (e) {
  if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
  if (!/^(ArrowLeft|ArrowRight|Home|End)$/.test(e.key)) return;
  var t = e.target;
  if (!t || !t.getAttribute || t.getAttribute('role') !== 'tab') return;
  var list = t.parentNode && t.parentNode.getAttribute && t.parentNode.getAttribute('role') === 'tablist' ? t.parentNode
    : (t.closest && t.closest('[role="tablist"]'));
  if (!list) return;
  var tabs = Array.prototype.filter.call(list.querySelectorAll('[role="tab"]'), function (b) {
    return !b.hidden && !b.disabled && b.getClientRects().length && b.closest('[role="tablist"]') === list;
  });
  var at = tabs.indexOf(t);
  if (at < 0 || tabs.length < 2) return;
  var to = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1
    : (at + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length;
  e.preventDefault();
  try { tabs[to].focus(); } catch (x) { }
});
/* Enter in a box of a popup presses its one main button (1.0.80): "Make an account", the
   portal's new password... did nothing - unless the box (or its form) takes Enter itself, or
   there is no single main button that destroys nothing. */
document.addEventListener('keydown', function (e) {
  if (e.key !== 'Enter' || e.defaultPrevented || e.isComposing || e.shiftKey || e.ctrlKey || e.altKey) return;
  var t = e.target;
  if (!t || t.tagName !== 'INPUT' || !/^(text|password|number|email|search|tel|url|)$/.test(t.type || '')) return;
  var body = $('modal-body'), foot = $('modal-foot');
  if (!body || !foot || !body.contains(t) || ($('modal') && $('modal').hidden)) return;
  if (t.form || t.onkeydown || (t.closest && t.closest('[data-enter-own]'))) return;
  var main = Array.prototype.filter.call(foot.querySelectorAll('.btn.primary'), function (b) {
    return !b.hidden && !b.disabled && !/\bdanger\b/.test(b.className) && b.offsetParent !== null;
  });
  /* never one that sets something going (1.0.80: Enter in a path box ran "Save and deploy
     now" with the path half typed) - deploy, issue, renew, restart, revoke, delete */
  if (main.length === 1 && main[0].getAttribute('data-no-enter')) return;
  if (main.length !== 1) return;
  e.preventDefault();
  main[0].click();
});
/* What takes something away, by its words, and what sets something going at once (1.0.83) */
var DANGER_WORDS = /^(Delete|Delete it|Delete them|Remove|Remove it|Take it off|Take it away|Take them away|Take the user away|Forget|Forget it|Forget them|Revoke|Revoke it|Revoke them|Clear the history|Clear them|Erase|Erase it|Drop it|Drop the request|Take it out(?! of service))\b/;
var ACTION_WORDS = /^(Save and deploy now|Move and issue now|Move, issue and deploy now|Deploy now|Deploy it there again now|Deploy them now|Add and issue now|Issue a new one|Issue it now|Order the ones switched on|Restart it|Restart now|Restart them|Power it off|Switch over|Move it now|Move back|Make it and put it in|Take it out of service|Upgrade now|Go back now|Start the sync)\b/;
function modal(title, build, buttons, narrow) {
  if (MODAL_OVER_WANTED) modalOverNow();
  if ($('modal')) delete $('modal').dataset.cert;   /* whose window it is: drawn by certBody */
  MODAL_GEN += 1;
  $('modal-title').textContent = title;
  modalAria();
  /* `narrow` is true for the small popup, or the name of another size. */
  $('modal-box').className = 'box' + (typeof narrow === 'string' ? ' ' + narrow
    : (narrow ? ' narrow' : ''));
  var body = $('modal-body');
  clear(body);
  MODAL_TYPED = 0;
  if (!body._typedHook) {
    body._typedHook = true;
    body.addEventListener('input', function (ev) {
      var t = ev.target;
      /* a search over a list is not something typed to keep */
      if (!t || t.type === 'search' || (t.closest && t.closest('.msect-find, .ct-kind-find, .gd-editor'))) return;
      MODAL_TYPED = MODAL_GEN;
    }, true);
  }
  if (typeof build === 'function') build(body); else if (build) body.appendChild(build);
  labelsFromPlaceholders(body);
  var keep = modalKeepOn(body);
  var foot = $('modal-foot');
  clear(foot);
  /* One order and one look in every popup (1.0.83): what takes something away red, asked
     twice and on the far left; on the right Close, then the rest, the main one last; what
     sets something going at once (a deployment, an issue, a restart...) asked first - a
     test is not. Buttons before a spacer stay on the left, as they were. */
  /* A popup that is itself the question ("No, leave it", "Not now") is not asked again */
  var asking = (buttons || []).some(function (b) { return b && b.close && !b.go && /^(No, leave it|Not now|Keep it|No)$/.test(String(b.words || '')); });
  var list = [], seenSpacer = (buttons || []).some(function (b) { return b && b.spacer; }), beforeSpacer = seenSpacer;
  (buttons || [{words: 'Close', close: true}]).forEach(function (b0) {
    if (!b0) return;
    if (b0.spacer) { beforeSpacer = false; return; }
    if (b0.admin && !ADMIN) return;
    var b = {};
    Object.keys(b0).forEach(function (k) { b[k] = b0[k]; });
    var w = String(b.words || '');
    if (b.go && !b.noDanger && (DANGER_WORDS.test(w) || b.icon === 'trash') && !/\bdanger\b/.test(b.cls || '') && asking) b.once = true;
    if (b.go && !b.noDanger && (DANGER_WORDS.test(w) || b.icon === 'trash')) b.cls = ((b.cls || '').replace(/\bprimary\b/, '') + ' danger').replace(/\s+/g, ' ').trim();
    var isDanger = /\bdanger\b/.test(b.cls || '');
    if (isDanger && b.go) b.left = true;
    if (beforeSpacer) b.left = true;
    if (b.go && !isDanger && !b.noConfirm && (b.confirm || (ACTION_WORDS.test(w) && !asking))) b.act = true;
    list.push(b);
  });
  var lefts = list.filter(function (b) { return b.left; }).sort(function (x, y) {
    return (/\bdanger\b/.test(y.cls || '') ? 1 : 0) - (/\bdanger\b/.test(x.cls || '') ? 1 : 0);
  });
  var rest = list.filter(function (b) { return !b.left; });
  var closes = rest.filter(function (b) { return b.close && !b.go; });
  var mains = rest.filter(function (b) { return closes.indexOf(b) < 0 && /\bprimary\b/.test(b.cls || ''); });
  var mids = rest.filter(function (b) { return closes.indexOf(b) < 0 && mains.indexOf(b) < 0; });
  list = lefts.concat(closes, mids, mains);
  var lastLeft = lefts.length ? lefts[lefts.length - 1] : null;
  list.forEach(function (b) {
    var button = el('button', 'btn cmd' + (b.cls ? ' ' + b.cls : ''), b.words);
    setButtonIcon(button, b.icon || iconForWords(b.words), b.words);
    if (b.enter === false || /^(deploy|refresh|power|ban|trash|delete|play|send|upload|import)$/.test(b.icon || iconForWords(b.words) || '')
        || /deploy|issue|renew|restart|revoke|delete|run|send/i.test(b.words || '')) button.setAttribute('data-no-enter', '1');
    if (b === lastLeft) button.classList.add('left');
    if (b.says) explain(button, b.says);
    /* offered but not to be done by this one (why in `title`, and said in the popup) */
    if (b.disabled) { button.disabled = true; if (b.title) button.title = b.title; }
    var run = function () {
      var was = MODAL_GEN;
      if (b.go) MODAL_TYPED = 0;           /* what was typed is being used */
      if (b.go) b.go(button);
      /* ...unless what the button did was open another popup in this one's
         place: closing then closed that one. (1.10.168) */
      if (b.close && MODAL_GEN === was) closeModal();
    };
    button.onclick = run;
    /* Anything that destroys is asked twice (1.0.52): the first click turns
       the buttons into "Really?", the second does it. Everything typed in
       the popup stays where it is. */
    if (/\bdanger\b/.test(b.cls || '') && b.go && !b.once) {
      button.onclick = function () {
        var strip = el('div', 'sure-strip');
        strip.appendChild(el('span', 'sure-q', 'Really? This cannot be taken back.'));
        var no = el('button', 'btn cmd', 'No, leave it');
        setButtonIcon(no, 'close', 'No, leave it');
        var yes = el('button', 'btn cmd danger', b.words);
        setButtonIcon(yes, b.icon || iconForWords(b.words), b.words);
        strip.appendChild(no);
        strip.appendChild(yes);
        var kept = Array.prototype.slice.call(foot.children).filter(function (c) { return !c.hidden; });
        kept.forEach(function (c) { c.hidden = true; });
        foot.appendChild(strip);
        no.onclick = function () { strip.remove(); kept.forEach(function (c) { c.hidden = false; }); no.blur(); };
        yes.onclick = function () { strip.remove(); kept.forEach(function (c) { c.hidden = false; }); run(); };
        setTimeout(function () { try { no.focus(); } catch (e) { } }, 0);
      };
    }
    if (b.act && b.go && !b.once) {
      button.onclick = function () {
        /* what it needs, looked at before it is asked (1.0.96: "It starts at once - go on?",
           and only after Yes "choose the target") - `ready` says what is missing itself */
        if (typeof b.ready === 'function' && b.ready(button) === false) return;
        var strip = el('div', 'sure-strip act');
        strip.appendChild(el('span', 'sure-q', typeof b.confirm === 'string' ? b.confirm : 'It starts at once - go on?'));
        var no = el('button', 'btn cmd', 'No, leave it');
        setButtonIcon(no, 'close', 'No, leave it');
        var yes = el('button', 'btn cmd primary', b.words);
        setButtonIcon(yes, b.icon || iconForWords(b.words), b.words);
        strip.appendChild(no);
        strip.appendChild(yes);
        var kept = Array.prototype.slice.call(foot.children).filter(function (c) { return !c.hidden; });
        kept.forEach(function (c) { c.hidden = true; });
        foot.appendChild(strip);
        no.onclick = function () { strip.remove(); kept.forEach(function (c) { c.hidden = false; }); no.blur(); };
        yes.onclick = function () { strip.remove(); kept.forEach(function (c) { c.hidden = false; }); run(); };
        setTimeout(function () { try { yes.focus(); } catch (e) { } }, 0);
      };
    }
    foot.appendChild(button);
  });
  /* Focus goes into the popup - its first box, or its main button - and
     back to where it came from when it closes. It stayed behind the popup,
     so Enter did nothing and Tab walked the page underneath. (1.10.159) */
  var opened = !$('modal').hidden;
  if (!opened) MODAL_FROM = document.activeElement;
  $('modal').hidden = false;
  /* A popup opened afresh opens at its top: the hidden one it is drawn in
     kept where the last one was scrolled to. */
  if (!opened && !keep) body.scrollTop = 0;
  /* A box to type in - never a switch or a box to tick (1.0.48): the certificate's popup
     opened on "renew automatically", and a stray Space turned it off. */
  var first = body.querySelector('input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]):not([disabled]), '
                                 + 'select:not([disabled]), textarea:not([disabled])')
    /* ...never a button that destroys something: a second Enter would
       press it. In a popup asking "erase all this?" it is the way out. */
    || modalFirstButton(foot);
  /* A box far down a long popup is not focused (1.0.34): the popup opened
     scrolled to it, its top - what it is about - out of sight. Its buttons
     are, without moving anything. */
  if (first) setTimeout(function () {
    try {
      var b = $('modal-body');
      if (b && b.contains(first)) {
        var r = first.getBoundingClientRect(), br = b.getBoundingClientRect();
        if (r.bottom > br.bottom) {
          var alt = modalFirstButton(foot);
          if (alt) alt.focus({preventScroll: true});
          return;
        }
      }
      if (keep) first.focus({preventScroll: true}); else first.focus();
      /* a box that cannot take the focus (in a closed part, hidden): its buttons do (1.0.95:
         the TLS settings opened with the focus left on the page behind) */
      if (!$('modal').contains(document.activeElement)) {
        var alt2 = modalFirstButton(foot);
        if (alt2) alt2.focus({preventScroll: true});
      }
    } catch (e) { }
  }, 0);
  return {body: $('modal-body'), foot: foot};
}
/* The popup's button the focus goes to: its main one, never one that destroys - and never one
   that cannot be pressed (1.0.106: "Approve" offered but not this account's, and the focus
   stayed on the page behind); then any other that can be, its Close among them. */
function modalFirstButton(foot) {
  return foot.querySelector('.btn.primary:not(.danger):not([disabled]):not([hidden])')
    || foot.querySelector('.btn:not(.danger):not([disabled]):not([hidden])');
}
/* Where the popup underneath was scrolled to (1.0.38). Closing a popup
   over another one draws the one underneath afresh, and that opened it at
   its top again - a test's "what the server served" looked at far down a
   certificate, and closing it threw the certificate back up. Kept while it
   is drawn again - its parts that come a moment later too - until it can
   be scrolled there, or whoever reads it scrolls himself. */
var MODAL_KEEP = null;
/* When a popup was last drawn again as the one underneath came back on top (1.0.96): what a
   window keeps of itself (a section's search) only then - not when it is opened afresh */
var MODAL_BACK_AT = 0;
function modalKeepPending() { return !!(MODAL_KEEP && Date.now() - MODAL_KEEP.at < 15000); }
function modalKeepOn(body) {
  if (!modalKeepPending()) { MODAL_KEEP = null; return null; }
  var keep = MODAL_KEEP, gen = MODAL_GEN, done = false;
  if (!keep.top) { MODAL_KEEP = null; return keep; }
  var stop = function () {
    if (done) return;
    done = true;
    ['wheel', 'touchstart', 'keydown', 'mousedown'].forEach(function (k) { body.removeEventListener(k, mine, true); });
    if (MODAL_KEEP === keep) MODAL_KEEP = null;
  };
  var mine = function () { stop(); };
  ['wheel', 'touchstart', 'keydown', 'mousedown'].forEach(function (k) { body.addEventListener(k, mine, true); });
  var tries = 0;
  var step = function () {
    if (done) return;
    /* Drawn again in the meantime - "Asking…" and then the real thing:
       the next drawing takes over. */
    if (MODAL_GEN !== gen || !body.isConnected) { done = true; return; }
    body.scrollTop = keep.top;
    if (Math.abs(body.scrollTop - keep.top) < 2 && tries > 75) { stop(); return; }
    if (++tries > 150) { stop(); return; }
    setTimeout(step, 20);
  };
  step();
  return keep;
}
var MODAL_FROM = null;
/* A popup over a popup (1.0.22): what `open` puts up goes on top of the one
   open now, which stays where it is underneath; closing the top one goes
   back to it. `back`, if given, runs once it is the one on top again - to
   draw it afresh after what was done over it. */
var MODAL_STACK = [];
var MODAL_IDS = ['modal', 'modal-box', 'modal-title', 'modal-x', 'modal-body', 'modal-foot'];
/* The popup underneath is put aside only when the new one really opens
   (1.0.44): an `open` that opens nothing - an API call that failed, an
   action that needs no popup - left the page under a hidden popup on top,
   where nothing could be clicked. */
var MODAL_OVER_WANTED = null;
function modalOver(open, back) {
  var cur = $('modal');
  if (!cur || cur.hidden) { open(); return; }
  MODAL_OVER_WANTED = {back: back, at: Date.now()};
  /* Opened at once, or a moment later once its data came - or never, and
     then the popup open now simply stays as it is. */
  open();
}
function modalOverNow() {
  var want = MODAL_OVER_WANTED;
  MODAL_OVER_WANTED = null;
  MODAL_KEEP = null;
  var cur = $('modal');
  if (!want || !cur || cur.hidden || Date.now() - want.at > 20000) return;
  var back = want.back;
  var n = MODAL_STACK.length;
  var oldX = $('modal-x');
  MODAL_IDS.forEach(function (id) { var e = $(id); if (e) e.id = id + '-under' + n; });
  cur.classList.add('under');
  var wrap = document.createElement('div');
  var underBox = $('modal-box-under' + n), underTitle = $('modal-title-under' + n);
  if (underBox && underTitle) underBox.setAttribute('aria-labelledby', underTitle.id);
  wrap.innerHTML = '<div class="modal over" id="modal" hidden><div class="box" id="modal-box" role="dialog" aria-modal="true" aria-labelledby="modal-title">'
    + '<div class="head"><h3 id="modal-title"></h3><button class="xbtn" id="modal-x" '
    + 'aria-label="Close"></button></div><div class="body" id="modal-body"></div>'
    + '<div class="foot" id="modal-foot"></div></div></div>';
  var fresh = wrap.firstChild;
  document.body.appendChild(fresh);
  if (oldX) $('modal-x').innerHTML = oldX.innerHTML;
  $('modal-x').onclick = closeModal;
  /* A click beside a popup does not close it (1.0.25): only its buttons do. */
  MODAL_STACK.push({el: cur, n: n, from: MODAL_FROM, close: MODAL_CLOSE, back: back});
  MODAL_CLOSE = null;
  MODAL_FROM = document.activeElement;
}
/* a question over the window that is open (not the browser's own dialog): yes runs go */
function modalSure(words, go, yesWords, noGo) {
  /* No popup open (a pane's save, 1.0.98): over the page itself. noGo runs on No. */
  var pop = document.getElementById('modal');
  var onPage = !pop || pop.hidden;
  var host = onPage ? document.body : (document.getElementById('modal-box') || document.body);
  var old = host.querySelector(':scope > .gd-sure');
  if (old && old._end) old._end(); else if (old) old.remove();
  var veil = el('div', 'gd-sure' + (onPage ? ' on-page' : ''));
  var box = el('div', 'gd-sure-box');
  box.setAttribute('role', 'alertdialog');
  box.appendChild(el('p', 'gd-sure-w', (typeof i18nText === 'function' && i18nText(words)) || words));
  var row = el('div', 'gd-sure-row');
  /* what is asked here throws something away: red, and the focus on No (1.0.95: one Enter
     after Escape lost the edits) - as the other questions of the pages */
  var no = cmdButton('No, leave it', 'x', 'gd-sure-no');
  var yes = cmdButton(yesWords || 'Yes', 'check', 'danger gd-sure-yes');
  var end = function () { veil.remove(); document.removeEventListener('keydown', key, true); };
  var nay = function () { end(); if (noGo) noGo(); };
  var key = function (ev) {
    if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); nay(); }
    else if (ev.key === 'Enter') {
      /* Enter presses what has the focus - "No" too; nothing focused in it: no */
      ev.preventDefault(); ev.stopPropagation();
      if (document.activeElement === yes) { end(); go(); } else nay();
    } else if (ev.key === 'Tab') {
      /* the focus stays on its two buttons */
      ev.preventDefault();
      (document.activeElement === yes ? no : yes).focus();
    }
  };
  veil._end = nay;
  no.onclick = nay;
  yes.onclick = function () { end(); go(); };
  row.appendChild(no); row.appendChild(yes);
  box.appendChild(row);
  veil.appendChild(box);
  veil.addEventListener('mousedown', function (ev) { if (ev.target === veil) nay(); });
  host.appendChild(veil);
  document.addEventListener('keydown', key, true);
  setTimeout(function () { no.focus(); }, 0);
}

function closeModal(sure) {
  var guarded = MODAL_LEAVE && MODAL_LEAVE.gen === MODAL_GEN;
  if (sure !== true && guarded && $('modal') && !$('modal').hidden) {
    var guard = MODAL_LEAVE;
    try { if (guard.fn(function () { MODAL_LEAVE = null; closeModal(true); }) === true) return; } catch (e) { /* closes */ }
  }
  /* Something typed into the popup and not sent (1.0.96): Escape, its x or Close ask first -
     a half-filled form went with a stray Escape. Its own buttons that do something do not. */
  if (sure !== true && !guarded && MODAL_TYPED && MODAL_TYPED === MODAL_GEN && $('modal') &&
      !$('modal').hidden) {
    modalSure('Leave what was typed here?', function () { MODAL_TYPED = 0; closeModal(true); },
                            'Leave it');
    return;
  }
  MODAL_TYPED = 0;
  MODAL_LEAVE = null;
  MODAL_OVER_WANTED = null;
  MODAL_KEEP = null;
  /* A time picker's list goes with the popup it was in (1.0.57). */
  Array.prototype.forEach.call(document.querySelectorAll('#modal .tp'), function (t) { if (t._close) t._close(); });
  MODAL_GEN += 1;
  $('modal').hidden = true;
  /* What the popup showed goes with it (1.0.101) - a key, a QR
     code, recovery codes stayed in the page, hidden, until another popup
     opened. Emptied a moment later, once nothing opened in its place. */
  var shutGen = MODAL_GEN, shut = $('modal');
  setTimeout(function () {
    if (MODAL_GEN !== shutGen || !shut.isConnected || !shut.hidden) return;
    ['modal-body', 'modal-foot'].forEach(function (id) {
      var n = shut.querySelector('#' + id);
      if (n) clear(n);
    });
  }, 60);
  /* The lists a popup's boxes floated over the page go with the popup. */
  setTimeout(function () {
    Array.prototype.forEach.call(document.querySelectorAll('.qs-float'), function (d) {
      if (!d._input || !d._input.isConnected || d._input.closest('#modal[hidden]')) d.remove();
    });
  }, 0);
  if (MODAL_CLOSE) { var f = MODAL_CLOSE; MODAL_CLOSE = null; f(); }
  var back = MODAL_FROM;
  MODAL_FROM = null;
  /* Over another popup: this one goes, and the one under it is the popup
     again - ids, focus and all. */
  var under = null;
  if (MODAL_STACK.length) {
    var top = $('modal');
    if (top) top.remove();
    under = MODAL_STACK.pop();
    MODAL_IDS.forEach(function (id) {
      var e = document.getElementById(id + '-under' + under.n);
      if (e) e.id = id;
    });
    under.el.classList.remove('under');
    modalAria();
    MODAL_CLOSE = under.close;
    MODAL_FROM = under.from;
  }
  if (back && back.isConnected && back.focus) { try { back.focus(); } catch (e) { } }
  if (under && under.back) {
    /* Drawn afresh a moment later - unless something was opened in the
       meantime (1.0.19): "Renew now" closes its question and opens the job's
       log over the certificate at once; redrawn now, the certificate took the
       log's place and the log was lost. Opened over it, it is redrawn once it
       is on top again; drawn in its place, it is not drawn over that. */
    var again = under.back, depth = MODAL_STACK.length, gen = MODAL_GEN;
    var underBody = under.el.querySelector('#modal-body');
    var top = underBody ? underBody.scrollTop : 0;
    setTimeout(function () {
      if (MODAL_GEN === gen) {
        MODAL_KEEP = {top: top, at: Date.now()};
        MODAL_BACK_AT = Date.now();
        again();
        return;
      }
      var below = MODAL_STACK[depth];
      if (MODAL_STACK.length > depth && below && below.el === under.el && !below.back) below.back = again;
    }, 0);
  }
}
/* Tab and Shift+Tab go round inside the popup while it is open. */
document.addEventListener('keydown', function (e) {
  if (e.key !== 'Tab' || !$('modal') || $('modal').hidden || $('card-lock')) return;
  var inside = Array.prototype.filter.call(
    $('modal-box').querySelectorAll('button, input, select, textarea, a[href], [tabindex]'),
    function (n) { return !n.disabled && n.tabIndex >= 0 && n.getClientRects().length; });
  if (!inside.length) return;
  var at = inside.indexOf(document.activeElement);
  if (e.shiftKey && at <= 0) { e.preventDefault(); inside[inside.length - 1].focus(); }
  else if (!e.shiftKey && (at < 0 || at === inside.length - 1)) {
    e.preventDefault();
    inside[0].focus();
  }
});
if ($('modal-x')) {
  $('modal-x').onclick = closeModal;
  /* A click beside the popup leaves it open (1.0.25): a stray click lost a
     half-filled form. It closes by its own buttons, its x, or Escape. */
}
document.addEventListener('keydown', function (e) {
  /* The card's notice over everything (1.0.115): Escape closed the popup behind it, or asked
     "Leave it?" under it - nothing behind the notice answers until the card is back. */
  if ($('card-lock')) return;
  /* A help popup open is the first thing Escape closes. (1.10.159) */
  if (e.key === 'Escape' && typeof SETHELP !== 'undefined' && SETHELP
      && SETHELP.style.display !== 'none') {
    hideHelp();
    /* A help shown by pointing goes with the popup under it (1.0.26): a pointer
       resting on a card took the first Escape, and a popup needed two. */
    if (!$('modal') || $('modal').hidden) return;
  }
  if (e.key !== 'Escape' || !$('modal') || $('modal').hidden) return;
  /* Escape closes what is on top, and only that: the column menu or the
     find box opened over the popup used to take the popup with them.
     (1.10.155) */
  if (typeof COLS_MENU !== 'undefined' && COLS_MENU) return;
  closeModal();
});

/* What icon a button deserves when nobody has said. Read off the words on
   it, because the words are chosen to say what it does: everything that lets
   go of something gets the same mark, everything that asks a machine gets
   another, and a button nobody thought about gets a plain tick rather than
   nothing at all. */
function iconForWords(words) {
  var w = String(words || '').toLowerCase();
  if (/\bno,|cancel|not now|leave it|leave the router|close$/.test(w)) return 'close';
  if (/erase|forget|delete|remove|take .* off|empty/.test(w)) return 'forget';
  if (/unfold|undo|put .* back|back in/.test(w)) return 'undo';
  if (/ban\b|ban /.test(w)) return 'ban';
  if (/whitelist|never ban/.test(w)) return 'shield';
  if (/fold/.test(w)) return 'fold';
  if (/fill|countr/.test(w)) return 'globe';
  if (/router|sync/.test(w)) return 'router';
  if (/key/.test(w)) return 'key';
  if (/download/.test(w)) return 'download';
  if (/import/.test(w)) return 'import';
  if (/export/.test(w)) return 'export';
  if (/load|paste|use my own/.test(w)) return 'upload';
  if (/fetch/.test(w)) return 'download';
  if (/password|sign/.test(w)) return 'lock';
  if (/make|add|new/.test(w)) return 'add';
  if (/end them|stop/.test(w)) return 'cancel';
  if (/everything about|look/.test(w)) return 'search';
  if (/save|set it|keep/.test(w)) return 'save';
  return 'check';
}

/** Ask before doing something that cannot be taken back. */
function confirmThen(title, words, buttonWords, go, danger) {
  modal(title, function (body) {
    var p = el('p', 'note');
    p.innerHTML = words;
    p.style.marginBottom = '0';
    body.appendChild(p);
  }, [
    {words: 'No, leave it', close: true},
    {words: buttonWords, cls: danger === false ? 'primary' : 'danger', close: true, once: true, noDanger: danger === false, go: go}
  ], true);
}
var ICONS = {
  /* GitHub's octocat, simplified (1.0.200): a file fetched from GitHub. */
  github: '<path d="M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21"/>',
  /* An envelope: mail (1.0.20). */
  /* An open book: a guide to read (1.0.110). */
  book: '<path d="M12 6.5C10 5 7 4.5 3.5 5v13.5C7 18 10 18.5 12 20c2-1.5 5-2 8.5-1.5V5C17 4.5 14 5 12 6.5z"/><path d="M12 6.5V20"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
  /* A phone: a code by SMS (1.0.76). */
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
  /* A pencil: change it. Used for every Edit in the pages (1.0.8). */
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
  /* Four panes: signing in with Windows (1.0.99). */
  windows: '<rect x="4" y="4" width="7" height="7" rx="0.6"/><rect x="13" y="4" width="7" height="7" rx="0.6"/>'
    + '<rect x="4" y="13" width="7" height="7" rx="0.6"/><rect x="13" y="13" width="7" height="7" rx="0.6"/>',
  /* A socket, a radio, and a plug with nothing behind it: the three doors
     that are the network rather than somebody signing in to something. */
  ethernet: '<rect x="4" y="9" width="16" height="10" rx="2"/>'
    + '<path d="M8 9V6h8v3M9 19v-4M12 19v-4M15 19v-4"/>',
  wifi: '<path d="M4 9a13 13 0 0 1 16 0"/><path d="M7 12.5a8.5 8.5 0 0 1 10 0"/>'
    + '<path d="M10 16a4 4 0 0 1 4 0"/><circle cx="12" cy="19" r="1"/>',
  home: '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/><path d="M10 20v-6h4v6"/>',
  plug: '<path d="M9 3v6M15 3v6"/><path d="M7 9h10v3a5 5 0 0 1-10 0z"/>'
    + '<path d="M12 17v4"/>',
  /* The switch every appliance has: the ring broken at the top, with the
     stroke standing in the gap. "Turn this one on." */
  power: '<path d="M12 3.5v7"/><path d="M7.8 6.3a7 7 0 1 0 8.4 0"/>',
  /* A token: the little fob with a number on it, whether it is a fob or an
     app pretending to be one. */
  token: '<rect x="3" y="7" width="18" height="10" rx="2.5"/>'
    + '<path d="M7.5 12h1.4M11.3 12h1.4M15.1 12h1.4"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  cancel: '<circle cx="12" cy="12" r="9"/><path d="M15 9l-6 6M9 9l6 6"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  close: '<path d="M6 6l12 12M18 6L6 18"/>',
  clear: '<path d="M6 6l12 12M18 6L6 18"/>',     /* a cross that keeps its words (1.0.253: Clear the filters) */
  spray: '<path d="M7 20h6v-9H7z"/><path d="M8 11V7h4v4"/><path d="M14 5h2M14 8h3"/>'
    + '<path d="M14 11h2M18 6h.01M19 10h.01"/>',
  in: '<path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/>'
    + '<path d="M14 12h7"/><path d="M18 9l3 3-3 3"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
  /* A funnel: the fields a search box can narrow by (1.0.25). */
  funnel: '<path d="M3.5 5h17l-6.5 7.6V19l-4 1.5v-7.9z"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v5h-5"/>',
  save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/>'
    + '<path d="M17 21v-8H7v8"/><path d="M7 3v5h8"/>',
  undo: '<path d="M9 14L4 9l5-5"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/>',
  down: '<path d="M12 4v12"/><path d="M7 11l5 5 5-5"/><path d="M5 20h14"/>',
  /* Move a row up a place. Used where a list has an order that decides
     something - which name server is asked first, and so which zone wins. */
  up: '<path d="M12 20V8"/><path d="M7 13l5-5 5 5"/>',
  lower: '<path d="M12 4v12"/><path d="M7 11l5 5 5-5"/>',
  trash: '<path d="M4 7h16"/><path d="M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>'
    + '<path d="M6 7l1 13a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-13"/><path d="M10 11v6M14 11v6"/>',
  forget: '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/>'
    + '<path d="M9 11l6 6M15 11l-6 6"/>',
  download: '<path d="M12 4v12"/><path d="M7 11l5 5 5-5"/><path d="M4 20h16"/>',
  /* Two sheets, one behind the other: what "copy this" looks like
     everywhere. */
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/>'
    + '<path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  upload: '<path d="M12 16V4"/><path d="M7 9l5-5 5 5"/><path d="M4 20h16"/>',
  /* Into acme and out of it (1.0.88): every Import one mark, every Export the other - an open
     box with the arrow going in, or coming out; Upload / Download stay for a plain file. */
  import: '<path d="M4 13v6a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-6"/><path d="M12 3v11"/><path d="M8 10l4 4 4-4"/>',
  export: '<path d="M4 13v6a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-6"/><path d="M12 14V3"/><path d="M8 7l4-4 4 4"/>',
  key: '<circle cx="8" cy="12" r="3.2"/><path d="M11.2 12H21"/><path d="M17 12v3"/>'
    + '<path d="M20 12v2.4"/>',
  router: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01"/>'
    + '<path d="M8 7l3 3 5-6"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/>'
    + '<path d="M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18z"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3"/>'
    + '<path d="M12.5 15H17"/>',
  history: '<path d="M3.5 12a8.5 8.5 0 1 0 2.6-6.1"/><path d="M3 4v4h4"/>'
    + '<path d="M12 7.5V12l3 2"/>',
  wall: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9.3h18M3 14.7h18"/>'
    + '<path d="M9 4v5.3M15 9.3v5.4M9 14.7V20"/>',
  fold: '<path d="M4 5c5 0 6 7 8 7"/><path d="M4 12h8"/><path d="M4 19c5 0 6-7 8-7"/>'
    + '<path d="M12 12h8"/><path d="M17 9l3 3-3 3"/>',
  /* Two links of a chain: the heartbeats checked by the other node (1.0.185). */
  link: '<path d="M10 13a5 5 0 0 0 7.07 0l3-3a5 5 0 0 0-7.07-7.07l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.07 0l-3 3a5 5 0 0 0 7.07 7.07l1.5-1.5"/>',
  net: '<rect x="3" y="5" width="18" height="14" rx="2"/>'
    + '<path d="M7 12h.01M10.5 12h.01M14 12h.01M17.5 12h.01"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="4" cy="6" r="1"/>'
    + '<circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/>',
  person: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c0-3.6 3.1-5.5 7-5.5s7 1.9 7 5.5"/>',
  people: '<circle cx="9" cy="8" r="3.2"/><path d="M2.5 20c0-3.4 2.9-5.2 6.5-5.2s6.5 1.8 6.5 5.2"/>'
    + '<path d="M16.5 5.2a3.2 3.2 0 0 1 0 5.6"/><path d="M18 14.9c2.1.6 3.5 2.2 3.5 5.1"/>',
  archive: '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9"/><path d="M10 13h4"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  db: '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6"/>'
    + '<path d="M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/>',
  gear: '<circle cx="12" cy="12" r="3"/>'
    + '<path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3'
    + 'M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  chart: '<path d="M4 19h16"/><path d="M5 15l4-5 4 3 6-8"/>',
  log: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5"/><path d="M9 13h7M9 17h5"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6"/><path d="M12 7.5h.01"/>',
  add: '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
  play: '<path d="M7 5v14l11-7z"/>',
  next: '<path d="M9 18l6-6-6-6"/>',
  unfold: '<path d="M6 9l6 6 6-6"/>',
  prev: '<path d="M15 18l-6-6 6-6"/>',
  last: '<path d="M7 18l6-6-6-6M17 6v12"/>',
  first: '<path d="M17 18l-6-6 6-6M7 6v12"/>',
  eye: '<path d="M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z"/>'
    + '<circle cx="12" cy="12" r="2.8"/>',
  /* The eye struck through: what is shown is hidden again (a password box's eye). */
  eyeoff: '<path d="M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z"/>'
    + '<circle cx="12" cy="12" r="2.8"/><path d="M4 4l16 16"/>',
  out: '<path d="M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4"/><path d="M10 16l4-4-4-4"/>'
    + '<path d="M14 12H3"/>',
  pulse: '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
  bell: '<path d="M6 16V11a6 6 0 1 1 12 0v5l1.5 2h-15L6 16z"/><path d="M10 20a2 2 0 0 0 4 0"/>',
  flag: '<path d="M5 21V4"/><path d="M5 5h11l-2 3.5L16 12H5z"/>',
  pin: '<path d="M9 4h6l-1 6 3 3H7l3-3z"/><path d="M12 13v7"/>',
  /* A five-pointed star: the default of a list - "this one, unless said
     otherwise". */
  star: '<path d="M12 3.5l2.6 5.3 5.8.8-4.2 4.1 1 5.8L12 16.8l-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/>',
  broom: '<path d="M14 3l7 7"/><path d="M12.5 5.5L18.5 11.5"/>'
    + '<path d="M11 7L4 14v6h6l7-7z"/><path d="M8 12l4 4"/>'
};

function iconMarkup(key, size) {
  return '<svg viewBox="0 0 24 24" width="' + (size || 17) + '" height="' + (size || 17)
    + '" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"'
    + ' stroke-linejoin="round" aria-hidden="true">' + (ICONS[key] || '') + '</svg>';
}

/** Put an icon on a button that is already on the page, keeping its words. */
/* What a button says decides import / export, whatever icon it was given (1.0.88: an Import
   had the upload arrow, Import from a source the download one, an Export the download one) */
function ioIcon(key, words) {
  var w = String(words || '').toLowerCase();
  if (/(^|\b)import/.test(w) && /(^|\b)export/.test(w)) return key;   /* both: its own */
  if (/(^|\b)import/.test(w)) return 'import';
  if (/(^|\b)export/.test(w)) return 'export';
  return key;
}
function setButtonIcon(button, key, label) {
  var words = label !== undefined ? label : button.textContent;
  key = ioIcon(key, words || button.title || button.getAttribute('aria-label') || '');
  button.innerHTML = iconMarkup(key) + (words ? '<span></span>' : '');
  if (words) button.querySelector('span').textContent = words;
  return button;
}

/** A button with an icon and a word. */
function cmdButton(label, key, cls) {
  var b = el('button', 'btn cmd' + (cls ? ' ' + cls : ''));
  b.type = 'button';
  return setButtonIcon(b, key, label);
}

/** A button that is only an icon, for a row that has no width to spare. */
function iconButton(key, title) {
  var b = el('button', 'btn iconbtn small');
  b.type = 'button';
  /* Red on hover is for what takes something away; the rest go blue (1.0.15). */
  if (['trash', 'close', 'power', 'off', 'remove', 'delete'].indexOf(key) < 0) b.classList.add('go');
  if (title) b.title = title;
  return setButtonIcon(b, key, '');
}
var SETHELP = null;
/* Something a machine said, shown the way it said it. The text is put in as
   text and never as markup, and it is drawn in a box that scrolls rather than
   one that wraps, so a long line from a router stays one line. */
function saidBox(text) {
  var box = el('div', 'joblines said');
  var line = el('div');
  line.textContent = String(text === undefined || text === null ? '' : text);
  box.appendChild(line);
  return box;
}
function helpBox() {
  if (!SETHELP) {
    SETHELP = el('div', 'sethelp');
    document.body.appendChild(SETHELP);
  }
  return SETHELP;
}
/** A value put inside the words `explain` and `richText` escape themselves:
    without anything that could be read as a tag, and NOT escaped here -
    escaped twice, "R&D" showed as "R&amp;D" (1.10.176). */
function wordsIn(text) {
  return String(text === undefined || text === null ? '' : text).replace(/[<>]/g, '');
}

function richText(text) {
  var safe = String(text === undefined || text === null ? '' : text)
    .replace(/[&<>"']/g, function (c) {
      /* The apostrophe as well. Every one of these lands in element content
         today, where it would not matter - but this reads as the page's
         escaper, and the first use of it inside an attribute would be an
         injection nobody looked for. */
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  /* A short list of tags that mean something in a sentence, and a line
     break, which is what a newline in one of these strings is asking for.
     Everything else stays as the characters somebody typed. */
  return safe.replace(/&lt;(\/?)(code|i|b|br|kbd)\s*\/?&gt;/g, '<$1$2>')
    .replace(/\n/g, '<br>');
}
/** What a setting says about itself, drawn rather than spelled out. These
    strings carry <code> around the thing somebody would type and <b> around
    the word that matters; printed as text they read as markup, which is what
    they looked like until now. */
function saysBlock(words) {
  var box = el('div', 'says');
  box.innerHTML = richText(words);
  return box;
}

function helpAt(over, html, at) {
  /* Nothing to say is not the same as an empty box. An element whose words
     have been folded into the one around it asks for nothing here. */
  if (!html) return;
  var box = helpBox();
  box._over = over;
  box.innerHTML = html;
  box.style.display = 'block';
  /* Where the pointer was when this opened. A redraw that takes the row away
     must not take the panel with it while somebody is holding still. */
  var mouse = MOUSE_AT || {x: -1, y: -1};
  box._mouseAt = (at && typeof at.clientX === 'number')
    ? {x: at.clientX, y: at.clientY} : {x: mouse.x, y: mouse.y};
  /* `at` is the mouse event that opened it, where there was one. */
  at = at || over;
  var wide = box.getBoundingClientRect();
  /* Where a pointer is, when there is one. A panel of a dozen lines anchored
     to a table row is a panel the size of a card, and wherever it is put it
     lands on something: over the row it covers the row, beside the row it
     covers the card next to it. Next to the POINTER is the one place that
     reads as deliberate, because it is where every tooltip anybody has ever
     used appears. The element is still the anchor when this was reached by
     keyboard, where there is no pointer to speak of. */
  if (at && typeof at.clientX === 'number' && (at.clientX || at.clientY)) {
    var x = at.clientX + 16;
    var y = at.clientY + 18;
    if (x + wide.width > window.innerWidth - 8) x = at.clientX - wide.width - 16;
    if (x < 8) x = 8;
    if (y + wide.height > window.innerHeight - 8) y = at.clientY - wide.height - 14;
    if (y < 8) y = Math.max(8, window.innerHeight - wide.height - 8);
    box.style.left = Math.round(x) + 'px';
    box.style.top = Math.round(y) + 'px';
    return;
  }
  at = (at && at.getBoundingClientRect) ? at.getBoundingClientRect()
                                        : over.getBoundingClientRect();
  var left = Math.min(Math.max(8, at.left), window.innerWidth - wide.width - 12);
  var top = at.bottom + 8;
  /* A row of a door card says a dozen things about itself, and a panel of a
     dozen things is half the height of the window. Under the row it runs off
     the bottom; over the row it lands on the header and the tabs and covers
     the very row somebody is pointing at. So a TALL panel goes BESIDE the
     thing where there is room for it, level with it, and nothing is covered
     at all. Small ones are left exactly where they always were. */
  var tall = wide.height > window.innerHeight / 3;
  var level = Math.max(8, Math.min(at.top, window.innerHeight - wide.height - 8));
  if (top + wide.height > window.innerHeight - 8) {
    if (tall && at.right + 8 + wide.width <= window.innerWidth - 8) {
      left = at.right + 8;
      top = level;
    } else if (tall && at.left - wide.width - 8 >= 8) {
      left = at.left - wide.width - 8;
      top = level;
    } else if (at.top - wide.height - 8 >= 8) {
      top = at.top - wide.height - 8;
    } else {
      top = level;
    }
  }
  box.style.left = left + 'px';
  box.style.top = top + 'px';
}
function hideHelp(e) {
  if (!SETHELP) return;
  /* A row that a redraw is taking away fires `mouseleave` on its way out,
     with the pointer exactly where it was. Closing on that is what made a
     panel disappear while somebody was reading it. The panel stays; the
     sweeper below takes it away once they actually move. */
  var from = e && e.currentTarget;
  if (from && from.nodeType === 1 && !from.isConnected) return;
  SETHELP.style.display = 'none';
}

/** Hold a box at the height it already has, while what is in it is replaced.

    A card redrawn by the live update empties and fills again inside one
    frame. The page is shorter in between, the browser moves the scroll to
    match, and what somebody sees is the whole column jumping every few
    seconds. Holding the height across the swap takes the jump away; letting
    go afterwards lets the card be whatever size it should now be. An open
    panel goes with it, because it was pointing at a row that no longer
    exists. */
function steady(host) {
  if (!host) return;
  /* Where the page is, so it can be put back. Holding the box at its old
     height and then letting go two frames later was worse than the thing it
     was meant to fix: the new content is rarely the same height as the old,
     so every refresh ended with a visible jump as the height was released.
     The scroll position is the thing that actually has to stay still. */
  host._wasAt = window.scrollY || window.pageYOffset || 0;
  hideHelp();
}

function settle(host) {
  if (!host || host._wasAt === undefined) return;
  var back = host._wasAt;
  host._wasAt = undefined;
  var now = window.scrollY || window.pageYOffset || 0;
  /* Only when the swap actually moved it, and without a smooth scroll -
     this is putting something back, not going somewhere. */
  if (Math.abs(now - back) > 1) window.scrollTo(0, back);
}

/* ---- the page stays where it is being read (1.0.105) ---------------------
   "When I click in Settings the page scrolls under my hands." A card redrawn
   - by the live refresh, by its own answer, by a click that opens a row - is
   emptied and filled again; anything that measures the page in between (the
   browser itself does, when the element that had the focus goes with the old
   content) sees it short, and the browser's own scroll anchoring then picked
   something else to hold on to: a click on a CRL row in Settings -> Accounts
   sent the pane 595 px up. One rule for the whole page instead of one fix in
   each of the hundreds of places that draw: what the reader is looking at
   - the thing just clicked, else what is in the middle of the frame - stays
   exactly where it is on the screen whatever is drawn around or in place of
   it. It is found again after a redraw by its place in the tree and its words.
   Only the reader moves the page: a wheel, a finger, a key, the scrollbar, or
   the page itself on purpose (scrollIntoView, scrollTo, focusing a box out of
   sight) - each of those takes what is in view then as the new thing held.
   Room the page lost under the frame (a row closed at the very bottom) is
   kept as empty room until the reader scrolls. A box emptied for "Loading…"
   keeps its height until what it was waiting for is in. Neither in a popup: it is as tall as
   what is in it (1.0.108). */
var VIEWKEEP = {at: null, user: 0, scrolled: 0, mut: 0, busy: false, held: false, tops: null,
            rooms: [], locks: [], focus: null, own: null, roomWait: 8000, drag: false};
var VIEW_ST = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollTop');
var VIEW_FOCUS = HTMLElement.prototype.focus;
function viewNow() { return (window.performance && performance.now) ? performance.now() : Date.now(); }
function viewRoot() { return document.scrollingElement || document.documentElement; }
function viewScrolls(n) {
  if (n === viewRoot()) return n.scrollHeight > n.clientHeight + 1;
  if (n.scrollHeight <= n.clientHeight + 1) return false;
  var oy = getComputedStyle(n).overflowY;
  return oy === 'auto' || oy === 'scroll' || oy === 'overlay';
}
/* The box that scrolls what `node` is in, as the reader sees it: the outermost one up to a
   popup or a fixed panel (a dialog's own body inside a dialog), else the page. A node in a
   small scrolled box of its own (a log, a wide table) is held by that box. */
function viewScroller(node) {
  var best = null, inner = null;
  for (var n = node && node.parentElement; n && n !== document.body && n !== document.documentElement; n = n.parentElement) {
    if (viewScrolls(n)) { best = n; if (!inner) inner = n; }
    var pos = getComputedStyle(n).position;
    /* (the box itself is no box of its own in it: held, a popup's whole body was what the
       reader looked at - its place on the screen, which moves as the popup is drawn taller) */
    if (pos === 'fixed') return best ? {sc: best, inner: inner && inner !== best ? inner : null} : null;
  }
  if (!best && viewScrolls(viewRoot())) best = viewRoot();
  return best ? {sc: best, inner: inner && inner !== best ? inner : null} : null;
}
/* In something that floats over the page (fixed: a popup, a menu, a panel): such a box is as tall
   as what is in it - room or a height kept in it made the popup itself grow and shrink by itself
   (1.0.108: "A new target" a frame taller, then shorter again on the next refresh). */
function viewFloats(n) {
  for (; n && n.nodeType === 1 && n !== document.body && n !== document.documentElement; n = n.parentElement) {
    if (getComputedStyle(n).position === 'fixed') return true;
  }
  return false;
}
/* Where on the screen: a banner come in over the frame moves the frame, and what is read
   in it stays where it was on the screen all the same. In a popup, where in the popup: it is
   centred, and as it is drawn taller or shorter it moves itself - "kept" by scrolling it and
   room under its end, it grew, moved, and was kept again on the next refresh, a few pixels
   up and down every five seconds (1.0.108). */
function viewTopOf(sc) {
  if (!sc || sc === viewRoot() || !viewFloats(sc)) return 0;
  return sc.getBoundingClientRect().top + sc.clientTop;
}
function viewText(n) {
  /* the first words only: the thing held may be a whole table */
  var out = '', w = document.createTreeWalker(n, 4), t;
  while (out.length < 120 && (t = w.nextNode())) out += t.nodeValue;
  return out.replace(/\s+/g, ' ').trim().slice(0, 80);
}
function viewShown(n) {
  if (!n || !n.isConnected) return false;
  var r = n.getBoundingClientRect();
  return r.width > 0 || r.height > 0;
}
function viewPath(sc, n) {
  var p = [];
  for (; n && n !== sc; n = n.parentElement) {
    var i = 0;
    for (var s = n.previousElementSibling; s; s = s.previousElementSibling) i++;
    p.unshift(i);
  }
  return n === sc ? p : null;
}
/* `n` as the thing held: where it is now, how to find it again. */
function viewHold(n, sc) {
  if (!n || !sc) return null;
  var path = viewPath(sc, n);
  if (!path) return null;
  var base = viewTopOf(sc), up = [];
  for (var a = n.parentElement; a && a !== sc && up.length < 12; a = a.parentElement) {
    up.push({el: a, top: a.getBoundingClientRect().top - base});
  }
  return {el: n, sc: sc, path: path, tag: n.tagName, cls: viewKind(n), key: viewKey(n),
          text: viewText(n), top: n.getBoundingClientRect().top - base, up: up, t: viewNow()};
}
/* What tells an element from its neighbours when it has no words (a switch): its id, or the
   id or name of the box in it. */
function viewKey(n) {
  var c = n.id ? n : (n.querySelector && n.querySelector('input, select, textarea'));
  if (!c) return '';
  if (c.id && document.querySelectorAll('[id="' + c.id.replace(/["\\]/g, '') + '"]').length === 1) return '#' + c.id;
  return c.getAttribute('name') ? '@' + c.getAttribute('name') : '';
}
function viewKind(n) { return String(n.getAttribute && n.getAttribute('class') || '').split(/\s+/)[0] || ''; }
function viewSame(n, a) {
  /* the kind of element: its first class - "open", "on" come and go with what was clicked */
  return n.tagName === a.tag && viewKind(n) === a.cls && viewKey(n) === a.key;
}
/* What is in the middle of the frame of the box the reader looks at. */
function viewPick() {
  var hit = document.elementFromPoint(window.innerWidth / 2, window.innerHeight / 2);
  var where = hit && viewScroller(hit);
  if (!where) return null;
  var sc = where.sc, root = sc === viewRoot();
  var r = root ? {top: 0, bottom: window.innerHeight, left: 0, right: window.innerWidth} : sc.getBoundingClientRect();
  var top = Math.max(r.top, 0), bottom = Math.min(r.bottom, window.innerHeight);
  var left = Math.max(r.left, 0), right = Math.min(r.right, window.innerWidth);
  var ys = [0.33, 0.5, 0.2, 0.7], xs = [0.5, 0.3, 0.7];
  for (var i = 0; i < ys.length; i++) {
    for (var j = 0; j < xs.length; j++) {
      var e = document.elementFromPoint(left + (right - left) * xs[j], top + (bottom - top) * ys[i]);
      if (!e || e === sc || !sc.contains(e) || e === document.body) continue;
      var w = viewScroller(e);
      if (!w || w.sc !== sc) continue;               /* over it: a popup, a fixed bar */
      if (w.inner) e = w.inner;                      /* a box of its own in it: the box */
      var stuck = false;
      for (var a = e; a && a !== sc; a = a.parentElement) {
        if (getComputedStyle(a).position === 'sticky') { stuck = true; break; }
      }
      if (stuck) continue;
      while (e.parentElement && e.parentElement !== sc && e.getBoundingClientRect().height < 6) e = e.parentElement;
      return viewHold(e, sc);
    }
  }
  return null;
}
function viewTake(node) {
  if (node && node.nodeType !== 1) node = node.parentElement;
  var w = node ? viewScroller(node) : null;
  /* a bar that sticks (the save bar) stays put by itself: what is read is around it */
  for (var a = node; w && a && a !== w.sc; a = a.parentElement) {
    if (getComputedStyle(a).position === 'sticky') { w = null; node = null; break; }
  }
  if (node && w) {
    if (w.inner && w.inner.contains(node)) node = w.inner;
    VIEWKEEP.at = viewHold(node, w.sc);
  } else {
    VIEWKEEP.at = viewPick();
    /* picked with the box at its very top, nobody holding anything (1.0.125): see viewKeep */
    if (VIEWKEEP.at) VIEWKEEP.at.atTop = VIEWKEEP.at.sc.scrollTop < 1;
  }
  viewTops();
}
/* The element held, found again: the same one, else the one drawn in its place (the same
   place in the tree, the same words - beside it when a row came or went before it). */
function viewFind(a) {
  if (a.el.isConnected && a.sc.contains(a.el) && viewShown(a.el)) return {el: a.el, top: a.top};
  /* by its own name first: a switch, a box - wherever it is drawn now */
  if (a.key) {
    var named = null;
    try {
      named = a.key.charAt(0) === '#' ? document.getElementById(a.key.slice(1))
        : a.sc.querySelector('[name="' + a.key.slice(1).replace(/["\\]/g, '') + '"]');
    } catch (e) { named = null; }
    for (var up = 0; named && up < 4 && !viewSame(named, a); up++) named = named.parentElement;
    if (named && a.sc.contains(named) && viewShown(named) && viewSame(named, a)) return {el: named, top: a.top};
  }
  var n = a.sc;
  for (var i = 0; i < a.path.length && n; i++) n = n.children[a.path[i]];
  if (n && viewShown(n) && n.parentElement) {
    /* the same place in the tree: the same words, else the same kind of element (a time that
       says "3 s ago" now) - or, when a row came or went before it, the one beside it */
    var kids = n.parentElement.children, at = a.path[a.path.length - 1], best = null;
    for (var k = 0; k < kids.length; k++) {
      if (viewSame(kids[k], a) && viewText(kids[k]) === a.text
          && (!best || Math.abs(k - at) < Math.abs(best.k - at))) best = {k: k, el: kids[k]};
    }
    if (best) return {el: best.el, top: a.top};
    if (viewSame(n, a) && (a.text || !a.key)) return {el: n, top: a.top};
  }
  /* gone and nothing in its place: whatever held it, still there */
  for (var u = 0; u < a.up.length; u++) {
    if (a.up[u].el.isConnected && viewShown(a.up[u].el)) return {el: a.up[u].el, top: a.up[u].top, up: true};
  }
  return null;
}
function viewTops() {
  /* where each box was, so a move of its own (not the reader's) is told apart */
  var m = VIEWKEEP.tops = new Map();
  if (VIEWKEEP.at) m.set(VIEWKEEP.at.sc, VIEWKEEP.at.sc.scrollTop);
}
function viewSet(sc, y) {
  VIEWKEEP.own = {sc: sc, y: y};
  VIEW_ST.set.call(sc, y);
  if (VIEWKEEP.tops) VIEWKEEP.tops.set(sc, sc.scrollTop);
}
/* Empty room under the end of the page, so a frame the content no longer reaches stays where it is. */
function viewRoom(sc, more, el) {
  if (sc !== viewRoot() && viewFloats(sc)) return;
  var room = null;
  VIEWKEEP.rooms = VIEWKEEP.rooms.filter(function (r) { if (r.isConnected && r._sc === sc) room = r; return r.isConnected; });
  /* what it is room for: the part of the box shown now (a Settings pane) - the box is shared,
     and the room went along to every other pane, a whole frame of nothing (1.0.106) */
  var part = el;
  while (part && part.parentElement && part.parentElement !== sc) part = part.parentElement;
  if (room && part && room._for !== part) { room.style.height = '0px'; room._for = part; }
  if (!room) {
    room = document.createElement('div');
    room.className = 'view-room';
    room.setAttribute('aria-hidden', 'true');
    room._sc = sc;
    room._for = part && part.parentElement === sc ? part : null;
    room.style.cssText = 'display:block;flex:none;width:1px;height:0px;margin:0;padding:0;border:0;'
      + 'pointer-events:none;visibility:hidden';
    (sc === viewRoot() ? document.body : sc).appendChild(room);
    VIEWKEEP.rooms.push(room);
  }
  room.style.height = Math.ceil((parseFloat(room.style.height) || 0) + more) + 'px';
  /* never kept for long: given back once nobody has drawn into it for a while */
  room._t = viewNow();
  clearTimeout(VIEWKEEP.roomTimer);
  VIEWKEEP.roomTimer = setTimeout(function () { viewRoomOut(VIEWKEEP.roomWait); }, VIEWKEEP.roomWait + 50);
}
/* The rooms gone (all of them: another pane shown) - or (`age` ms: nobody has drawn into
   them for that long) cut to the part in the frame now: the room on the screen taken away
   moved everything up by its height (a resize, a wheel turned down - 1.0.106); what is left of
   it is given back as the reader scrolls up out of it (viewRoomBack). */
function viewRoomOut(age) {
  var now = viewNow();
  VIEWKEEP.rooms = VIEWKEEP.rooms.filter(function (room) {
    if (room.isConnected && age && now - (room._t || 0) < age) return true;
    if (room.isConnected && age) return viewRoomCut(room);
    if (room.parentNode) room.parentNode.removeChild(room);
    return false;
  });
}
/* A room cut to what keeps the frame where it is (none below it): false when none is left. */
function viewRoomCut(room) {
  var sc = room._sc, h = parseFloat(room.style.height) || 0;
  var view = sc === viewRoot() ? window.innerHeight : sc.clientHeight;
  var need = Math.max(0, Math.ceil(sc.scrollTop + view - (sc.scrollHeight - h)));
  if (need >= h) return true;
  if (need > 0) { room.style.height = need + 'px'; return true; }
  room.parentNode.removeChild(room);
  return false;
}
/* Another pane or tab shown in the same box: nothing of the last one is held or kept. */
function viewReset() {
  VIEWKEEP.at = null;
  VIEWKEEP.focus = null;
  VIEWKEEP.tops = null;
  viewRoomOut(0);
}
/* ...given back as the reader scrolls up out of it. */
function viewRoomBack() {
  VIEWKEEP.rooms = VIEWKEEP.rooms.filter(function (room) {
    if (!room.isConnected) return false;
    var sc = room._sc;
    /* room for a pane no longer shown: gone */
    if (room._for && (!room._for.isConnected || room._for.parentElement !== sc || !viewShown(room._for))) {
      room.parentNode.removeChild(room);
      return false;
    }
    return viewRoomCut(room);
  });
}
/* A box emptied for a "Loading…": its height kept until what it waited for is in. */
function viewLock(node) {
  if (!node || node.nodeType !== 1 || !node.isConnected || !node.firstChild || node.style.minHeight) return;
  if (node === document.body || node === document.documentElement) return;
  var h = node.offsetHeight;
  /* ...never in a popup: drawn anew by what the reader did (a module picked, a part opened), it
     stayed as tall as before for seconds and then shrank by itself */
  if (h > 24 && !viewFloats(node)) VIEWKEEP.locks.push({el: node, h: h, t: viewNow()});
}
function viewLocks() {
  var now = viewNow();
  VIEWKEEP.locks = VIEWKEEP.locks.filter(function (l) {
    if (!l.el.isConnected) { if (l.on) l.el.style.minHeight = ''; return false; }
    var words = viewText(l.el);
    if (l.on) {
      if (words === l.words && now - l.t < 4000) return true;
      l.el.style.minHeight = '';
      return false;
    }
    /* drawn again in the same go: nothing to hold */
    if (!/(…|\.\.\.)$/.test(words) || words.length > 80 || l.el.offsetHeight >= l.h - 4) return false;
    l.on = true;
    l.words = words;
    l.t = now;
    l.el.style.minHeight = l.h + 'px';
    setTimeout(function () { viewKeep(); }, 4100);
    return true;
  });
}
/* The focus, put back on what was drawn in place of the element that had it. */
function viewRefocus() {
  var f = VIEWKEEP.focus, on = document.activeElement;
  /* only for a focus the redraw took: one the reader took away (a click on the page, Esc) stays
     away - put back, Space opened and closed the row instead of turning the page (1.0.106) */
  if (f && f.left) { VIEWKEEP.focus = null; return; }
  if (!f || f.el.isConnected || (on && on !== document.body && on !== document.documentElement)) return;
  if (viewNow() - f.t > 60000) { VIEWKEEP.focus = null; return; }
  var got = viewFind(f);
  if (!got || got.up || !got.el.isConnected || got.el.tabIndex < 0 || got.el.disabled) { VIEWKEEP.focus = null; return; }
  try { VIEW_FOCUS.call(got.el, {preventScroll: true}); } catch (e) { /* none */ }
  f.el = got.el;
}
/* Whether a batch of changes can move what is held: one inside its box or around it, not one
   in something that floats over the page (fixed: the help, a toast, a popup). */
function viewMatters(list) {
  var a = VIEWKEEP.at;
  if (!a || !a.sc || !a.sc.isConnected || !list || !list.length) return true;
  for (var i = 0; i < list.length; i++) {
    var t = list[i].target;
    if (t && t.nodeType !== 1) t = t.parentElement;
    if (!t || t === a.sc || a.sc.contains(t) || t.contains(a.sc)) return true;
    var fixed = false;
    for (var n = t; n && n !== document.body && n !== document.documentElement; n = n.parentElement) {
      /* ...a popup with the box held in it is around it */
      if (getComputedStyle(n).position === 'fixed') { fixed = !n.contains(a.sc); break; }
    }
    if (!fixed) return true;
  }
  return false;
}
function viewKeep() {
  if (VIEWKEEP.busy) return;
  VIEWKEEP.busy = true;
  try {
    if (VIEWKEEP.locks.length) viewLocks();
    viewRefocus();
    var a = VIEWKEEP.at;
    if (!a || !a.sc.isConnected || (a.sc !== viewRoot() && !viewShown(a.sc))) { viewTake(null); viewRoomBack(); return; }
    /* Moved since the keeper last saw or set it, by the reader: what is in view now is held,
       nothing is put back. A wheel turned over the Settings drew the help under the pointer
       before the scroll was heard of, and the scroll was undone - the page stuck (1.0.106).
       Moved with nobody at it (the browser cutting a box that got shorter) is put back. */
    var was = VIEWKEEP.tops && VIEWKEEP.tops.get(a.sc), now = viewNow();
    if (was !== undefined && Math.abs(a.sc.scrollTop - was) >= 1 && (VIEWKEEP.drag || now - VIEWKEEP.user < 500)) {
      VIEWKEEP.scrolled = now;
      viewTake(null);
      viewRoomBack();
      return;
    }
    var got = viewFind(a);
    if (!got) { viewTake(null); viewRoomBack(); return; }
    /* A box at its very top, what was held only picked from the middle of the frame, stays at
       its top (1.0.125, as the browser's own scroll anchoring): the Overview on a phone opened
       537 px down, under its header - the certificates' four tiles drawn in front of isemon's
       tile, held in the middle, pushed it down and the page was scrolled after it. */
    if (a.atTop && a.sc.scrollTop < 1) { viewTake(null); viewRoomBack(); return; }
    var base = viewTopOf(a.sc);
    var gr = got.el.getBoundingClientRect();
    var d = gr.top - base - got.top;
    if (Math.abs(d) >= 0.5) {
      var sc = a.sc, want = sc.scrollTop + d, root = sc === viewRoot();
      var view = root ? window.innerHeight : sc.clientHeight;
      var max = sc.scrollHeight - view;
      if (want < 0) want = 0;
      /* a popup: as tall as what is in it, so no room - the end is the end */
      if (want > max && !root && viewFloats(sc)) want = max;
      if (want > max) {
        /* room only as far as what is held stays in sight (a third of the frame of it at least,
           all of it when it is smaller), and never more than half a frame - never a frame with
           nothing in it (1.0.106) */
        var top = root ? 0 : sc.getBoundingClientRect().top + sc.clientTop;
        /* ...the room there already counted in: rooms kept one after another (the end drawn
           shorter again and again) made a frame of nothing all the same */
        var had = 0;
        VIEWKEEP.rooms.forEach(function (r) { if (r.isConnected && r._sc === sc) had += parseFloat(r.style.height) || 0; });
        var cap = Math.min(max - had + view / 2, sc.scrollTop + gr.bottom - top - Math.min(Math.max(gr.height, 0), view / 3));
        if (want > cap) want = Math.max(max, cap);
        if (want > max) viewRoom(sc, want - max, got.el);
      }
      viewSet(sc, want);
    }
    if (!got.up && got.el !== a.el) {
      /* held from now on: the element drawn in its place */
      var again = viewHold(got.el, a.sc);
      if (again) { again.top = a.top; again.t = a.t; VIEWKEEP.at = again; }
    }
    /* the end drawn longer again: the room it no longer needs (below the frame) given back -
       left, the reader scrolled on down into it, and it was added to (1.0.106) */
    if (VIEWKEEP.rooms.length) viewRoomBack();
  } catch (e) {
    VIEWKEEP.at = null;
  } finally {
    VIEWKEEP.busy = false;
    if (VIEWKEEP.watch) VIEWKEEP.watch.takeRecords();
  }
}
(function () {
  if (typeof MutationObserver !== 'function' || typeof Map !== 'function' || !VIEW_ST || !VIEW_ST.set) return;
  var opt = {capture: true, passive: true};
  /* what the reader does that moves the page */
  /* (The room under the end is never taken away as the reader goes on down: in the frame, it
     moved everything up by its height - 1.0.106. Below the frame there is none to scroll to;
     it is given back as the reader scrolls up out of it.) */
  var mine = function () {
    VIEWKEEP.user = viewNow();
  };
  ['wheel', 'touchstart', 'touchmove', 'touchend'].forEach(function (k) { window.addEventListener(k, mine, opt); });
  document.addEventListener('keydown', function (e) {
    var t = e.target, typing = t && (liveControl(t) || t.isContentEditable);
    if (/^(ArrowUp|ArrowDown|PageUp|PageDown|Home|End)$/.test(e.key) && !typing) mine();
    else if (e.key === ' ' && !typing && !(t && /^(BUTTON|SUMMARY|A)$/.test(t.tagName))) mine();
    else if (e.key === 'Tab') mine();
    /* a key that works the thing focused: that thing is held */
    if ((e.key === 'Enter' || e.key === ' ') && t && t !== document.body && !VIEWKEEP.busy) viewTake(t);
  }, opt);
  document.addEventListener('pointerdown', function (e) {
    var t = e.target;
    VIEWKEEP.held = true;
    /* the scrollbar, a middle button: the reader scrolls */
    if (e.button === 1 || (t && t.nodeType === 1 && (t === viewRoot() || (viewScrolls(t) && e.offsetX >= t.clientWidth)))) {
      mine();
      VIEWKEEP.drag = true;
    }
    /* the thing pressed, not the icon inside it */
    var c = t && t.closest ? t.closest('button, a, label, summary, tr, li, input, select, textarea, [role=button], [tabindex]') : null;
    /* pressed somewhere else than what has the focus: the focus is left on purpose */
    var f = VIEWKEEP.focus;
    if (f && t && t.nodeType === 1 && !(f.el.isConnected && f.el.contains(t))) VIEWKEEP.focus = null;
    if (c) t = c;
    if (t && t !== document.documentElement && t !== document.body) viewTake(t);
  }, opt);
  document.addEventListener('pointerup', function () { VIEWKEEP.held = false; VIEWKEEP.drag = false; }, opt);
  document.addEventListener('pointercancel', function () { VIEWKEEP.held = false; VIEWKEEP.drag = false; }, opt);
  document.addEventListener('focusin', function (e) {
    var t = e.target, w = t && t.nodeType === 1 && t !== document.body ? viewScroller(t) : null;
    var h = w ? viewHold(t, w.sc) : null;
    if (h) VIEWKEEP.focus = h;
  }, opt);
  /* the focus leaving an element still on the page (a click on nothing, Esc, a script's
     blur): left on purpose, not taken by a redraw - looked at once the redraw is done */
  document.addEventListener('focusout', function (e) {
    var f = VIEWKEEP.focus, t = e.target;
    if (!f || f.el !== t) return;
    setTimeout(function () { if (VIEWKEEP.focus === f && t.isConnected && document.activeElement !== t) f.left = true; }, 0);
  }, opt);
  window.addEventListener('resize', function () { VIEWKEEP.at = null; }, opt);
  /* on the window, capturing, and before anything else listening (the help hidden on a scroll):
     the reader's scroll is heard before what it makes others draw (1.0.106) */
  window.addEventListener('scroll', function (e) {
    var sc = e.target === document || e.target === window ? viewRoot() : e.target;
    if (!sc || sc.nodeType !== 1) return;
    var was = VIEWKEEP.tops && VIEWKEEP.tops.get(sc);
    if (was !== undefined && Math.abs(sc.scrollTop - was) < 0.5) return;   /* sideways, or ours */
    var now = viewNow();
    var reader = VIEWKEEP.held || now - VIEWKEEP.user < 500 || now - VIEWKEEP.scrolled < 250;
    var a = VIEWKEEP.at;
    if (!reader && a && a.sc === sc && now - VIEWKEEP.mut < 100) {
      /* moved by nobody, in the frame something was drawn: by the drawing - put back. Later
         than that it is the browser's own finding (Ctrl+F) or a tool: the place is taken. */
      viewKeep();
      return;
    }
    if (a && a.sc !== sc && !sc.contains(a.sc) && !reader) return;    /* a box of its own */
    VIEWKEEP.scrolled = now;
    if (!VIEWKEEP.busy) { viewTake(null); viewRoomBack(); }
  }, opt);
  /* the page scrolling on purpose: what is in view after it is held */
  /* `target` scrolled itself (`inside`: scrolled into view - the boxes around it move) */
  var meant = function (target, inside) {
    var a = VIEWKEEP.at;
    if (!a || !a.sc.isConnected) return;
    if (!target || target === window || target === document || target === viewRoot()
        || target === document.body || target === a.sc || (target.contains && target.contains(a.sc))
        || (inside && a.sc.contains(target))) {
      VIEWKEEP.at = null;
      VIEWKEEP.scrolled = viewNow();
      /* the new place held once it is there - before anything is drawn over it */
      requestAnimationFrame(function () { if (!VIEWKEEP.at && !VIEWKEEP.busy) viewTake(null); });
    }
  };
  var wrap = function (proto, name, who) {
    var orig = proto && proto[name];
    if (typeof orig !== 'function') return;
    proto[name] = function () {
      var r = orig.apply(this, arguments);
      meant(who ? who(this, arguments) : this, name === 'scrollIntoView');
      return r;
    };
  };
  wrap(Element.prototype, 'scrollIntoView');
  wrap(Element.prototype, 'scrollTo');
  wrap(Element.prototype, 'scrollBy');
  wrap(Element.prototype, 'scroll');
  wrap(window, 'scrollTo', function () { return window; });
  wrap(window, 'scrollBy', function () { return window; });
  wrap(window, 'scroll', function () { return window; });
  Object.defineProperty(Element.prototype, 'scrollTop', {
    configurable: true, enumerable: VIEW_ST.enumerable,
    get: VIEW_ST.get,
    set: function (y) {
      /* put back where it was (by code of its own) is not going anywhere */
      var was = VIEWKEEP.tops && VIEWKEEP.tops.get(this);
      VIEW_ST.set.call(this, y);
      if (was === undefined || Math.abs(Number(y) - was) >= 1) meant(this);
    }
  });
  /* a box focused out of sight is scrolled to by the browser: on purpose */
  HTMLElement.prototype.focus = function (o) {
    var out = false;
    if (!(o && o.preventScroll) && VIEWKEEP.at && this.isConnected) {
      var r0 = this.getBoundingClientRect();
      out = r0.bottom < 0 || r0.top > window.innerHeight;
    }
    var r = VIEW_FOCUS.apply(this, arguments);
    if (out) meant(this, true);
    return r;
  };
  VIEWKEEP.watch = new MutationObserver(function (list) {
    /* only what was drawn in, or around, what is read: the help, a toast, a popup that floats
       over the page move nothing in it */
    if (!viewMatters(list)) return;
    VIEWKEEP.mut = viewNow();
    viewKeep();
  });
  var go = function () {
    VIEWKEEP.watch.observe(document.documentElement, {childList: true, subtree: true, characterData: true,
                                                  attributes: true, attributeFilter: ['class', 'style', 'hidden', 'open']});
  };
  if (document.documentElement) go();
}());

/* ---- a scrolled box drawn anew stays where it was (1.0.300) -------------------------------
   Every list and card of the pages is drawn again after something done in it - a switch, an
   edit saved or closed, a refresh, the live update. A scrolled box inside what was drawn again
   (a list's own table, a log, a pane) was a new box, which began at the top: the list jumped
   to its start. Where each box was scrolled to is noted while it is on the page; a box drawn in
   the same place (the same kind, under the same named part of the page) within a while of the
   old one going is put back there - once, and not over what the reader then did. Popups keep
   their own (modal). A page of a list turned by its pager begins at its top, as asked. */
var SCROLL_KEEP = {at: new WeakMap(), gone: [], pager: 0, busy: false};
function scrollSig(n) {
  var parts = [], c = n;
  while (c && c.nodeType === 1 && c !== document.body) {
    if (c.id) { parts.unshift('#' + c.id); break; }
    var p = c.parentNode, i = 0;
    if (p && p.children) {
      for (var k = 0; k < p.children.length; k++) {
        var o = p.children[k];
        if (o === c) break;
        if (o.tagName === c.tagName && o.className === c.className) i++;
      }
    }
    parts.unshift(c.tagName + '.' + String(c.className || '').replace(/\s+/g, '.') + ':' + i);
    c = p;
  }
  return parts.join('>');
}
function scrollKeepOff(n) {
  return !n || n === document.documentElement || n === document.body ||
    !!(n.closest && n.closest('#modal, .modal, [role="dialog"], .ctx-menu, .palette'));
}
(function scrollKeepWatch() {
  if (typeof document === 'undefined' || !window.MutationObserver || !VIEW_ST) return;
  document.addEventListener('scroll', function (e) {
    var n = e.target;
    if (!n || n.nodeType !== 1 || SCROLL_KEEP.busy || scrollKeepOff(n)) return;
    SCROLL_KEEP.at.set(n, {sig: scrollSig(n), top: VIEW_ST.get.call(n), left: n.scrollLeft});
  }, true);
  document.addEventListener('click', function (e) {
    if (e.target && e.target.closest && e.target.closest('.pager, .lt-pager')) SCROLL_KEEP.pager = Date.now();
  }, true);
  var held = function (root, out) {
    var one = SCROLL_KEEP.at.get(root);
    if (one && (one.top >= 1 || one.left >= 1)) out.push(one);
    if (root.querySelectorAll) {
      Array.prototype.forEach.call(root.querySelectorAll('.scroll, [class*="scroll"], div, section, pre, ul, tbody'), function (n) {
        var x = SCROLL_KEEP.at.get(n);
        if (x && (x.top >= 1 || x.left >= 1)) out.push(x);
      });
    }
  };
  var back = function (root) {
    if (!SCROLL_KEEP.gone.length) return;
    var now = Date.now();
    SCROLL_KEEP.gone = SCROLL_KEEP.gone.filter(function (g) { return now - g.when < 20000; });
    if (!SCROLL_KEEP.gone.length || now - SCROLL_KEEP.pager < 1500) return;
    var cand = [root];
    if (root.querySelectorAll) Array.prototype.push.apply(cand, root.querySelectorAll('div, section, pre, ul, tbody, table'));
    cand.forEach(function (n) {
      if (n.nodeType !== 1 || scrollKeepOff(n) || !n.isConnected) return;
      var sig = null;
      for (var i = 0; i < SCROLL_KEEP.gone.length; i++) {
        var g = SCROLL_KEEP.gone[i];
        sig = sig || scrollSig(n);
        if (g.sig !== sig) continue;
        SCROLL_KEEP.gone.splice(i, 1);
        var tries = 0;
        var put = function () {
          if (!n.isConnected) return;
          SCROLL_KEEP.busy = true;
          try {
            if (g.top >= 1 && VIEW_ST.get.call(n) < 1) {
              VIEW_ST.set.call(n, g.top);
              if (VIEWKEEP.tops) VIEWKEEP.tops.set(n, VIEW_ST.get.call(n));
            }
            if (g.left >= 1 && n.scrollLeft < 1) n.scrollLeft = g.left;
          } finally { SCROLL_KEEP.busy = false; }
          SCROLL_KEEP.at.set(n, {sig: sig, top: VIEW_ST.get.call(n), left: n.scrollLeft});
          /* rows still coming in (a list loaded after its frame): again until it is there */
          if (g.top >= 1 && Math.abs(VIEW_ST.get.call(n) - g.top) > 2 && ++tries < 20)
            setTimeout(put, 100);
        };
        put();
        break;
      }
    });
  };
  var mo = new MutationObserver(function (list) {
    var now = Date.now();
    list.forEach(function (m) {
      Array.prototype.forEach.call(m.removedNodes, function (r) {
        if (r.nodeType !== 1) return;
        var out = [];
        held(r, out);
        out.forEach(function (x) { SCROLL_KEEP.gone.push({sig: x.sig, top: x.top, left: x.left, when: now}); });
      });
    });
    list.forEach(function (m) {
      Array.prototype.forEach.call(m.addedNodes, function (a) { if (a.nodeType === 1) back(a); });
    });
  });
  var start = function () { mo.observe(document.documentElement, {childList: true, subtree: true}); };
  if (document.documentElement) start();
}());

/** Whether an answer is the one already on the page.

    The live update asks every few seconds and most of the time nothing has
    changed. Redrawing a card that is the same card is a clear-and-rebuild
    for nothing, and on a page somebody has scrolled down it is a visible
    flicker every few seconds. */
/** Is somebody pointing at something inside this?

    A panel is open and it belongs to a row in here. Redrawing now takes that
    row out of the page, the panel is left pointing at nothing, and a second
    later it disappears - which from the other side of the screen is a popup
    that closes by itself while you are reading it. */
/** Whether somebody is doing something inside a part of the page that a
    refresh would draw again: typing into a box drawn there (the boxes the
    page is built with have names of their own, and stay where they are), or
    words selected in it a moment ago. Never for long: past half a minute the
    list is drawn again whatever, so that a selection left lying about never
    stops it for good. (1.10.168) */
var HOLD_SINCE = 0, SELECTED_AT = 0;
document.addEventListener('selectionchange', function () { SELECTED_AT = Date.now(); });
function userHolds(host) {
  if (!host) return false;
  var held = false;
  var on = document.activeElement;
  if (on && on !== document.body && host.contains(on) && !on.id && liveControl(on)
      && !(on.closest && on.closest('.modal, #modal'))) {
    /* A list open or a box typed in holds it as long as it is (1.0.123). */
    return true;
  }
  if (LIVE_PRESS && LIVE_PRESS.isConnected && host.contains(LIVE_PRESS)) return true;
  if (!held && Date.now() - SELECTED_AT < 15000) {
    try {
      var sel = window.getSelection ? window.getSelection() : null;
      if (sel && !sel.isCollapsed && sel.anchorNode && host.contains(sel.anchorNode)) held = true;
    } catch (e) { /* no selection to ask about */ }
  }
  if (!held) { HOLD_SINCE = 0; return false; }
  if (!HOLD_SINCE) HOLD_SINCE = Date.now();
  if (Date.now() - HOLD_SINCE > 30000) { HOLD_SINCE = 0; return false; }
  return true;
}

function pointerBusy(host) {
  if (!host || !SETHELP || SETHELP.style.display !== 'block') return false;
  var over = SETHELP._over;
  return !!(over && host.contains && host.contains(over));
}

function sameAsDrawn(host, d) {
    /* Whatever has changed can wait for the pointer to move. Deliberately
       WITHOUT writing down what would have been drawn, so that the moment
       the panel closes the next pass draws it. */
    if (pointerBusy(host)) return true;
    var said;
    try {
      /* The minute goes into the key. Anything drawn with "2 min ago" in
         it is a different picture a minute later even when the data is
         not, and a card that said "2 min ago" for an hour because nothing
         new arrived was a card that was lying. */
      said = JSON.stringify(d) + '@' + Math.floor(Date.now() / 60000);
    } catch (e) {
      return false;
    }
    if (host._drew === said) return true;
    host._drew = said;
    return false;
}

function explain(over, words, extra) {
  if (!over || !words) return over;
  var html = '<div>' + richText(words) + '</div>' + (extra || '');
  /* One thing pointed at, one panel - and it says what THAT thing is.
     Until 1.10.156 an element inside another that explains itself was
     folded into it, both ways: a row of the Traffic list took in what every
     address, name and mark in it said, so pointing anywhere at a row showed
     a column of a dozen paragraphs, the same ones twice where both ends were
     private or both had no name. Now each keeps its own words; the panel is
     always the innermost one under the pointer, and moving back out of it
     onto the row shows the row's again. One panel at a time, as before. */
  /* The browser's own tooltip is taken away rather than left beside this one:
     both showing at once is what somebody actually sees, a white box sitting
     on top of the page's own dark one saying the same thing twice. */
  if (over.getAttribute && over.getAttribute('title')) {
    over.removeAttribute('title');
  }
  if (!over.getAttribute('aria-label')) {
    /* Only the tags richText knows taken out (1.0.101): a path such as
       /var/log/remote/<host>/ kept its <host>. */
    /* In the page's language (1.0.103): cut to 300 characters or with its
       tags taken out, the English never matched a translation. */
    var spoken = String(words).replace(/<\/?(?:b|i|em|strong|code|kbd|br)\s*\/?>/gi, '');
    if (typeof i18nText === 'function') {
      /* Words with tags in them (<i>, <code>) are among the rich ones only
         (1.0.19): the help of a setting stayed English to a screen reader -
         or came out half of it, a pattern taking a piece of the sentence. */
      var tr = (typeof I18N === 'object' && I18N.rich && typeof i18nFold === 'function')
        ? I18N.rich.get(i18nFold(words)) : undefined;
      if (tr === undefined) tr = i18nText(String(words));
      if (tr && tr !== String(words)) spoken = String(tr).replace(/<[^>]*>/g, '');
    }
    over.setAttribute('aria-label', spoken.slice(0, 300));
  }
  over.dataset.explains = '1';
  /* The words may change while the listeners stay: they are put on once, and
     what they show is read fresh each time. */
  over._explainHtml = html;
  if (over._explained) return over;
  over._explained = true;
  /* Every one of these asks whether there is anything to say: words taken
     off later leave the listeners in place, saying nothing and hiding
     nothing. */
  over.addEventListener('mouseenter', function (e) {
    if (over._explainHtml) helpAt(over, over._explainHtml, e);
  });
  over.addEventListener('mouseleave', function (e) {
    if (!over._explainHtml) return;
    /* Back out onto something around it that says something of its own:
       that is what is pointed at now. */
    var to = e && e.relatedTarget;
    for (var up = over.parentNode; up && up.nodeType === 1 && up !== document.body;
         up = up.parentNode) {
      if (up._explainHtml && to && up.contains(to)) {
        helpAt(up, up._explainHtml, e);
        return;
      }
    }
    hideHelp(e);
  });
  over.addEventListener('focus', function () {
    if (over._explainHtml) helpAt(over, over._explainHtml);
  });
  over.addEventListener('blur', function (e) {
    if (over._explainHtml) hideHelp(e);
  });
  return over;
}
var MOUSE_AT = {x: -1, y: -1};
document.addEventListener('mousemove', function (e) {
  MOUSE_AT = {x: e.clientX, y: e.clientY};
}, true);

/* A panel left open over something that has since been redrawn away points at
   nothing - but only once somebody has MOVED. A list that redraws itself
   every few seconds used to take the row out from under a still pointer, and
   this closed the panel a second later: a popup that vanishes by itself
   while it is being read. Nothing redraws under a pointer any more (see
   `pointerBusy`); this is what catches the rest. */
setInterval(function () {
  if (!SETHELP || SETHELP.style.display !== 'block') return;
  var over = SETHELP._over;
  if (!over || over.isConnected) return;
  var was = SETHELP._mouseAt;
  if (was && Math.abs(was.x - MOUSE_AT.x) < 4 && Math.abs(was.y - MOUSE_AT.y) < 4) {
    return;                      // the pointer has not moved; leave it be
  }
  hideHelp();
}, 1000);
window.addEventListener('scroll', hideHelp, true);
function peek(title, ask, draw, jump) {
  var mine = ++PEEK;
  var buttons = [{words: 'Close', close: true}];
  /* ...but not when it is the page they are already on. Pressing it there
     closed the popup and did nothing whatever, which reads as a button that
     is broken rather than as one that had nowhere to go. */
  if (jump && jump.tab !== TAB) {
    buttons.unshift({words: jump.words, cls: 'primary', icon: jump.icon, close: true,
                     go: function () {
                       /* A jump that carries its own way there - the Log with
                          its filter set (1.0.103) - takes it. */
                       if (typeof jump.go === 'function') { jump.go(); return; }
                       /* To the very page meant, not only its tab (1.0.37):
                          Open Upgrades opened whichever settings page was last. */
                       if (jump.pane && typeof PANE !== 'undefined') PANE = jump.pane;
                       showTab(jump.tab);
                       if (jump.pane && typeof showPane === 'function') setTimeout(function () { showPane(jump.pane); }, 0);
                     }});
  }
  modal(title, function (body) {
    body.appendChild(el('p', 'center muted', 'Asking…'));
  }, buttons);
  var ticket = modalTicket();
  Promise.resolve(ask()).then(function (d) {
    if (mine !== PEEK || !modalStill(ticket)) return;  /* they moved on */
    var body = $('modal-body');
    clear(body);
    draw(body, d);
    explainWhatWasDrawn(body);
  }).catch(function (e) {
    if (mine !== PEEK || !modalStill(ticket)) return;
    var body = $('modal-body');
    clear(body);
    body.appendChild(el('p', 'center bad', String((e && e.message) || e)));
  });
}

/** The line of plain facts a popup opens with. */
function peekFacts(pairs) {
  var box = el('div', 'facts');
  pairs.forEach(function (one) {
    if (!one) return;
    var cell = el('div', 'fact');
    /* A long value - an address, a version - gets two columns (1.0.37). */
    var vtext = one[1] && one[1].nodeType ? (one[1].textContent || '') : String(one[1] === undefined || one[1] === null ? '' : one[1]);
    /* (a node - a host name in monospace - is wider per letter: win1.example.test broke in two) */
    if (vtext.length > (one[1] && one[1].nodeType ? 14 : 22)) cell.className = 'fact wide';
    cell.appendChild(el('span', 'k', one[0]));
    var v = el('span', 'v');
    if (one[1] && one[1].nodeType) v.appendChild(one[1]); else { v.textContent = one[1]; v.title = String(one[1] === undefined || one[1] === null ? '' : one[1]); }
    cell.appendChild(v);
    box.appendChild(cell);
  });
  return box;
}

function pageSays(label, page, pages) {
  var where = ' You are on page ' + (page + 1) + ' of ' + pages + '.';
  if (label === 'First' || label === 'Newest') {
    return 'Back to the first page of this list.' + where;
  }
  if (label === 'Back') return 'The page before this one.' + where;
  if (label === 'On' || label === 'Next') return 'The next page of this list.' + where;
  return 'The last page of this list.' + where;
}

/** Headers into cells: words, or {words, cls} for a column that is not drawn
    flush left, or an array of either for a run of columns that belong
    together - an address, its name, its flag - handed in as one so that the
    headers and the cells can never drift apart. */
function headCells(headers) {
  var flat = [];
  (headers || []).forEach(function (h) {
    if (Array.isArray(h)) { flat.push.apply(flat, h); } else { flat.push(h); }
  });
  return flat.map(function (h) {
    return h && h.cls ? el('th', h.cls, h.words || '') : el('th', '', h);
  });
}

/* Every table of the pages (1.0.165): its rows scroll inside it under headings
   that stay, and past LT_PER rows it is paged - the same buttons as every
   list. The lists the daemon pages itself (`own`: the events, the outgoing
   mail, the certificates and the jobs) keep their own. The page a table
   is on is kept while it is drawn again by itself. */
var LT_PER = 50;
var LT_PAGE = {};
function listTable(headers, rows, cell, cls, opts) {
  opts = opts || {};
  rows = Array.isArray(rows) ? rows : [];
  if (!opts.own && rows.length > LT_PER) {
    var key = (cls || '') + '|' + headCells(headers).map(function (th) { return th.textContent; }).join('|');
    var box = el('div', 'lt-paged');
    var pages = Math.ceil(rows.length / LT_PER);
    var draw = function (page) {
      page = Math.max(0, Math.min(pages - 1, page || 0));
      LT_PAGE[key] = page;
      clear(box);
      var t = listTable(headers, rows.slice(page * LT_PER, (page + 1) * LT_PER),
                        function (r, n) { return cell(r, n + page * LT_PER); }, cls, {own: false, inner: true});
      box.appendChild(t);
      var pg = el('div', 'pager lt-pager');
      box.appendChild(pg);
      pager(pg, page, LT_PER, rows.length, function (p) { draw(p); t = null; });
    };
    draw(LT_PAGE[key] || 0);
    return box;
  }
  var wrap = el('div', 'scroll' + (opts.own ? '' : ' lt-held'));
  var table = el('table', cls || 'plain');
  var thead = el('thead'), tr = el('tr');
  /* A header is its words, or {words, cls} when the column it names is not
     drawn flush left - a number, a mark - so that the word above a column
     sits over the column and not beside it. */
  headCells(headers).forEach(function (th) { tr.appendChild(th); });
  thead.appendChild(tr);
  table.appendChild(thead);
  var body = el('tbody');
  /* An empty list says so in one row rather than leaving a bare header
     (1.0.15). `cls` may carry an `empty` text after a '|': 'plain|Nothing yet'. */
  var words = 'Nothing here';
  if (cls && cls.indexOf('|') >= 0) { words = cls.slice(cls.indexOf('|') + 1); cls = cls.slice(0, cls.indexOf('|')); table.className = cls || 'plain'; }
  if (!rows.length) {
    var tr0 = el('tr', 'empty-row'), td0 = el('td', 'muted', words);
    td0.colSpan = Math.max(1, headers.length);
    tr0.appendChild(td0);
    body.appendChild(tr0);
  }
  rows.forEach(function (r, n) {
    var line = cell(r, n);
    if (line && line.nodeType === 1 && line.tagName === 'TR' && !line._rec
        && r && typeof r === 'object' && !Array.isArray(r)) {
      line._rec = r;
    }
    body.appendChild(line);
  });
  table.appendChild(body);
  table._cell = cell;
  wrap.appendChild(table);
  if (rows.length && !opts.free) ltSteady(table, (cls || '') + '|' + headers.length);
  /* ...and whatever else its records hold that has a name, as columns out
     of sight until somebody asks for them (1.10.156). */
  return wrap;
}

/* Columns that do not jump (acme 1.0.9): a list drawn again - a switch in a
   row, the auto refresh, "2 min ago" become "3 min ago" - had the browser
   share the width out anew by what each cell says that moment, and every
   column moved left and right. The widths the list had when it was first
   drawn with rows are kept (as shares of the width, so a window made wider or
   narrower still fits) for every later drawing of the same list: what grows
   wraps inside its column; nothing else moves. Kept for the page's life; a
   list whose columns are shown or hidden is a list of its own. */
var LT_WIDTHS = {};
/* The width a list had where it was wider than its box (1.0.19): on a phone
   the shares were of the box, every column squeezed under its words, and the
   tags of one cell lay over the next. Kept at its own width, it scrolls in its
   box as it did before it was kept. */
var LT_PX = {};
function ltSteady(table, base) {
  var visible = function () {
    var ths = table.tHead ? table.tHead.rows[0].cells : [];
    return Array.prototype.filter.call(ths, function (th) { return th.offsetParent !== null || th.getClientRects().length; });
  };
  var keyOf = function (ths) {
    return base + '|' + ths.map(function (th) { return th.textContent.trim(); }).join('|');
  };
  var apply = function (ths, shares, px) {
    /* A colgroup of its own: the headings' own widths are cols.js's. */
    var cg = table.querySelector('colgroup.lt-steady');
    if (cg) cg.remove();
    cg = document.createElement('colgroup');
    cg.className = 'lt-steady';
    var all = table.tHead.rows[0].cells;
    Array.prototype.forEach.call(all, function (th) {
      var col = document.createElement('col');
      var i = ths.indexOf(th);
      if (i < 0) col.style.visibility = 'collapse';
      else col.style.width = shares[i] + '%';
      cg.appendChild(col);
    });
    table.insertBefore(cg, table.firstChild);
    table.style.tableLayout = 'fixed';
    var box = table.parentElement;
    table.style.width = px && box && px > box.clientWidth + 1 ? px + 'px' : '';
  };
  var measure = function () {
    /* Widths somebody set by hand (cols.js) come first. */
    if (!table.isConnected || table.classList.contains('cols-set')) return;
    var ths = visible();
    if (!ths.length) return;
    var key = keyOf(ths);
    var got = LT_WIDTHS[key];
    if (got && got.length === ths.length) {
      apply(ths, got, LT_PX[key]);
      /* Something that does not fit its kept column (a long word wider than any
         before): laid out by its words once more - still before the paint. */
      var over = Array.prototype.some.call(table.querySelectorAll('tbody td'), function (td) {
        return td.scrollWidth > td.clientWidth + 2;
      });
      if (!over) return;
      var cg0 = table.querySelector('colgroup.lt-steady');
      if (cg0) cg0.remove();
      table.style.tableLayout = '';
      table.style.width = '';
    }
    var widths = ths.map(function (th) { return th.getBoundingClientRect().width; });
    var total = widths.reduce(function (a, b) { return a + b; }, 0);
    if (total < 50) return;                     /* not laid out (a hidden tab) */
    LT_WIDTHS[key] = widths.map(function (w) { return Math.round(w / total * 10000) / 100; });
    var holder = table.parentElement;
    LT_PX[key] = holder && total > holder.clientWidth + 1 ? Math.ceil(total) : 0;
    apply(ths, LT_WIDTHS[key], LT_PX[key]);
  };
  /* Put in place before it is painted where the list is known already;
     measured once it is in the page otherwise. */
  var tries = 0;
  var later = function () {
    if (table.isConnected) { measure(); return; }
    if (++tries < 20) requestAnimationFrame(later);
  };
  /* A microtask runs once the code that drew it has put it in the page and
     before the browser paints: the kept widths are there in the first frame. */
  Promise.resolve().then(later);
}

/* ---- paging, once, for every table that needs it ------------------------- */
function pager(id, page, per, total, go, capped) {
  var host = typeof id === 'string' ? $(id) : id;
  clear(host);
  var pages = Math.max(1, Math.ceil((total || 0) / per));
  /* A page past the end - the window rolled on, or rows were erased - is
     an empty table with no way back (1.10.176): taken to the last page. */
  if (total > 0 && page >= pages && go && !capped) {
    setTimeout(function () { go(pages - 1); }, 0);
    return;
  }
  if (pages <= 1) return;
  /* A total the daemon stopped counting at is not the end of the list:
     "Last" then would be a page from the middle of it, said to be the last.
     It says "more than", and Last is left to the order turned round.
     (1.10.168) */
  capped = !!capped;
  function button(words, key, to, off, says) {
    var b = cmdButton(words, key, 'small');
    b.disabled = !!off;
    explain(b, says);
    b.onclick = function () { go(to); };
    host.appendChild(b);
  }
  /* The same four buttons as every other list on the page (1.10.160): the
     lists paged here can be ordered by any of their headings, so "newer" and
     "older" said something that was only true of one order. */
  button('First', 'first', 0, page === 0, pageSays('First', page, pages));
  button('Back', 'prev', Math.max(0, page - 1), page === 0, pageSays('Back', page, pages)
         + ' The filters above stay as they are.');
  var says = el('span', 'muted', capped
    ? 'page ' + (page + 1) + ' of more than ' + num(pages) + ' · more than ' + num(total)
      + ' row(s)'
    : 'page ' + (page + 1) + ' of ' + pages + ' · ' + num(total) + ' row(s)');
  explain(says, 'How many rows match the filters above, and where in them this page is. '
    + 'How many are shown at a time is the last box in the filter row.');
  host.appendChild(says);
  button('Next', 'next', Math.min(pages - 1, page + 1), page >= pages - 1,
         pageSays('Next', page, pages) + ' The filters above stay as they are.');
  button('Last page', 'last', pages - 1, page >= pages - 1 || capped, capped
    ? 'The list goes on past what was counted. To reach its other end, make the time window '
      + 'shorter or the search narrower - or, in a list whose headings sort, order it the other '
      + 'way round by its heading.' : pageSays('Last', page, pages));
}

function debounce(fn, ms) {
  var t = null;
  return function () {
    var args = arguments, self = this;
    clearTimeout(t);
    t = setTimeout(function () { fn.apply(self, args); }, ms);
  };
}

/* ==========================================================================
   What is acme's own from here on: the state the helpers above expect, the
   one way the pages ask the daemon, and the sweep that turns every `title`
   into the page's own panel.
   ========================================================================== */
var ADMIN = false;           /* set by the page: may this sign-in change things */
var TAB = '';
var PEEK = 0;
function showTab(name) { if (typeof window.optShowTab === 'function') window.optShowTab(name); }

/** Ask the daemon, through this page's PHP. A body makes it a POST. */
/* Every question has a deadline (1.0.66): behind the VIP address, an answer
   on its way when the address moved to the other node never came, the
   connection waited for good, and a page that asks again only after an
   answer - the upgrade's progress among them - stood still until F5.
   Aborted, the browser drops that connection and the next question goes to
   whichever node holds the address now. `wait` (seconds) for the slow ones. */
var API_WAIT_GET = 20, API_WAIT_POST = 150;
/* Whether the session is really gone (1.0.73): asked three times, two
   seconds apart; one answer that knows the session is enough. */
var SIGNED_OUT_CHECK = null;
function signedOutForSure() {
  if (SIGNED_OUT_CHECK) return SIGNED_OUT_CHECK;
  var admin = /\/admin\//.test(location.pathname);
  var ask = function () {
    return fetch('?api=' + (admin ? 'whoami' : 'me'), {credentials: 'same-origin'}).then(function (r) {
      if (r.status === 401) return 'gone';
      if (!r.ok) return 'unknown';
      return r.json().then(function (d) { return (admin ? d.who : d.me) ? 'here' : 'gone'; });
    }).catch(function () { return 'unknown'; });
  };
  var wait = function (ms) { return new Promise(function (ok) { setTimeout(ok, ms); }); };
  var tries = 0, gone = 0;
  var round = function () {
    return wait(tries ? 2000 : 600).then(ask).then(function (said) {
      tries++;
      if (said === 'here') return false;
      if (said === 'gone') gone++;
      if (gone >= 3) return true;
      if (tries >= 8) return gone >= 2;
      return round();
    });
  };
  SIGNED_OUT_CHECK = round().then(function (v) { SIGNED_OUT_CHECK = null; return v; });
  return SIGNED_OUT_CHECK;
}
function signedOutNow() {
  /* Changes not saved: said, not reloaded - the reload asked "leave the
     page?" every five seconds, for good (1.0.57). */
  var unsaved = (typeof DIRTY === 'object' && DIRTY && Object.keys(DIRTY).length) ||
                (typeof PENDING === 'object' && PENDING && Object.keys(PENDING).length);
  /* ...and what is typed in a popup open (1.0.48): the portal's request form was lost with the
     reload, without a word. */
  var m = document.getElementById('modal');
  if (!unsaved && m && !m.hidden) {
    unsaved = Array.prototype.some.call(m.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]), textarea'),
                                        function (x) { return String(x.value || '') !== String(x.defaultValue || '') && String(x.value || '').trim() !== ''; });
  }
  if (!unsaved) {
    try { if (!/\/admin\//.test(location.pathname)) sessionStorage.setItem('acme-signed-out', '1'); } catch (e) { }
    location.reload();
  }
  else if (!window.SIGNED_OUT_SAID) {
    window.SIGNED_OUT_SAID = true;
    toast('signed out - the changes not saved are lost; reload the page to sign in again', 'bad');
  }
  throw new Error('signed out');
}
function api(what, body, wait) {
  var opts = {credentials: 'same-origin'};
  if (body !== undefined && body !== null) {
    opts.method = 'POST';
    opts.headers = {'Content-Type': 'application/json'};
    opts.body = JSON.stringify(body || {});
  }
  var limit = wait || (opts.method ? API_WAIT_POST : API_WAIT_GET), timer = null, late = false;
  if (typeof AbortController === 'function') {
    var ac = new AbortController();
    opts.signal = ac.signal;
    timer = setTimeout(function () { late = true; ac.abort(); }, limit * 1000);
  }
  return fetch('?api=' + what, opts).catch(function (e) {
    clearTimeout(timer);
    var err = new Error(late ? 'the server did not answer in ' + limit + ' s'
                             : 'the server could not be reached');
    err.unreachable = true;
    throw err;
  }).then(function (r) {
    clearTimeout(timer);
    if (r.status === 423 && typeof cardLockedSaid === 'function') {
      /* The card of a sign-in with a certificate is out, or its page was not checking (1.0.113,
         1.0.114): checked at once - the notice says it, nothing else does. A page that does not
         watch it (switched on after it was loaded) loads itself again, to watch it. */
      if (!cardLockedSaid() && !window.CARD_RELOADING) {
        window.CARD_RELOADING = true;
        /* ...at most once a minute in this tab: never a loop of loads. */
        var cr = 0;
        try { cr = Number(sessionStorage.getItem('acme.card.reloaded') || 0); } catch (e) { cr = 0; }
        if (!(Date.now() - cr >= 0 && Date.now() - cr < 60000)) {
          try { sessionStorage.setItem('acme.card.reloaded', String(Date.now())); } catch (e) { }
          cardLater({port: 1}, '');
        }
      }
      var lk = new Error('the card is out - put back the card you signed in with');
      lk.unreachable = true;
      lk.status = 423;
      throw lk;
    }
    if (r.status === 401 && !/^(login|portal-login)/.test(what)) {
      /* Asked again before the page is left (1.0.73): behind the VIP address
         a node that is restarting, or that has just got the address, may say
         401 for a moment - and reloading then broke the page in the middle
         of an upgrade. Meanwhile the answer is "not reached", so whatever
         asks every few seconds asks again. */
      return signedOutForSure().then(function (gone) {
        if (!gone) {
          var err = new Error('the server could not be reached');
          err.unreachable = true;
          throw err;
        }
        return signedOutNow();
      });
    }
    return r.text().then(function (text) {
      var data;
      try { data = JSON.parse(text); }
      catch (e) {
        /* nginx's own pages, not the daemon's answer (1.0.36). */
        if (r.status === 429 || r.status === 503 && /limit/i.test(text)) throw new Error('too many attempts - wait a minute and try again');
        if (r.status === 502 || r.status === 503 || r.status === 504) {
          var down = new Error('the server is not answering just now - try again in a moment');
          down.unreachable = true;     /* nginx with nothing behind it - a restart */
          throw down;
        }
        if (r.status === 413) throw new Error('that is more than the server takes');
        throw new Error('the page got something that is not an answer');
      }
      if (!r.ok || !data || data.ok === false) {
        data = data || {};
        var err = new Error(data.error || ('HTTP ' + r.status));
        err.status = r.status;
        err.detail = data.detail || '';
        /* the field of the form a refusal is about, and its label as the daemon said it */
        if (data.field) { err.field = String(data.field); err.label = String(data.label || ''); }
        /* The API restarting in an upgrade (1.0.120): PHP says how far it is, from root's file -
           not reached, and expected; the page's band is told. */
        if (r.status === 503 && data.upgrading && typeof data.upgrading === 'object') {
          err.unreachable = true;
          err.upgrading = data.upgrading;
          if (typeof upgradeHeard === 'function') { try { upgradeHeard(data.upgrading); } catch (e2) { } }
        }
        throw err;
      }
      return data;
    });
  });
}

/** Every `title` already drawn, given the page's own panel instead. */
/* No browser tooltip anywhere (1.0.157): whatever gets a title - drawn now or
   later, by any part of the pages - says it in the page's own panel instead,
   and a picture's <title> becomes its aria-label. A title put on after
   explain() had run, or on something drawn later without explainWhatWasDrawn,
   showed the browser's white box - beside the page's own one, too. */
function nativeTipsAway(root) {
  if (!root || !root.querySelectorAll) return;
  var one = function (el) {
    if (!el.getAttribute || el.tagName === 'IFRAME') return;       /* an iframe's title is for screen readers */
    var said = el.getAttribute('title');
    if (!said) return;
    if (el.closest && el.closest('.sethelp')) return;
    if (el.dataset && el.dataset.explains) {
      el.removeAttribute('title');
      el._explainHtml = '<div>' + richText(said) + '</div>';
      return;
    }
    explain(el, said);
  };
  if (root.nodeType === 1) one(root);
  Array.prototype.forEach.call(root.querySelectorAll('[title]'), one);
  Array.prototype.forEach.call(root.querySelectorAll('svg title'), function (t) {
    var svg = t.closest('svg');
    if (svg && !svg.getAttribute('aria-label')) svg.setAttribute('aria-label', (t.textContent || '').trim());
    if (svg && svg.getAttribute('aria-labelledby') === t.id) svg.removeAttribute('aria-labelledby');
    t.parentNode.removeChild(t);
  });
}
/* Long explaining paragraphs - a pane's lede, a card's note - in two lines
   (1.0.157): a click opens the rest in place, and the whole is in the page's
   panel on the pointer. Never a warning or an error, nor one with a link or a
   button in it, nor anything in a dialog: those are read whole. */
var FOLD_SEEN = null;
function longWordsFolded(root) {
  if (!root || !root.querySelectorAll || !document.body.classList.contains('fold-words')) return;
  var list = [];
  if (root.matches && root.matches('p.note, .ctl-lede')) list.push(root);
  Array.prototype.push.apply(list, root.querySelectorAll('p.note, .ctl-lede'));
  list.forEach(function (p) {
    if (p._folded || p.closest('.modal, .sethelp, .says') ||
        /(^|\s)(bad|warn|good|err|ok)(\s|$)/.test(p.className) ||
        p.querySelector('a, button, input, select, textarea')) return;
    p._folded = true;
    p.classList.add('fold');
    var mark = function () {
      if (!p.isConnected) return;
      if (!p.clientHeight || p.classList.contains('open')) return;
      var cut = p.scrollHeight > p.clientHeight + 2;
      p.classList.toggle('cut', cut);
      if (cut && !p.dataset.explains) {
        explain(p, p.textContent);
        p._explainHtml = '<div>' + p.innerHTML + '</div>';
      }
    };
    p.addEventListener('click', function () { p.classList.toggle('open'); });
    foldMeasured(p, mark);
  });
}
/* Run mark(node) when the node is seen and whenever its size changes - a pane
   drawn hidden has nothing to measure yet, and the page's language makes a
   text longer or shorter. */
function foldMeasured(node, mark) {
  if (typeof ResizeObserver === 'function') {
    if (!FOLD_SEEN) FOLD_SEEN = new ResizeObserver(function (rows) {
      rows.forEach(function (r) { if (r.target._foldMark) r.target._foldMark(); });
    });
    node._foldMark = mark;
    FOLD_SEEN.observe(node);
  } else {
    setTimeout(mark, 60);
    setTimeout(mark, 800);
  }
}
(function () {
  if (typeof MutationObserver !== 'function' || typeof document === 'undefined') return;
  var go = function () {
    nativeTipsAway(document.body);
    longWordsFolded(document.body);
    new MutationObserver(function (list) {
      list.forEach(function (m) {
        if (m.type === 'attributes') { if (m.target.getAttribute('title')) nativeTipsAway(m.target); return; }
        Array.prototype.forEach.call(m.addedNodes, function (n) {
          if (n.nodeType === 1) { nativeTipsAway(n); longWordsFolded(n); labelsFromPlaceholdersIn(n); }
        });
      });
    }).observe(document.body, {subtree: true, childList: true, attributes: true, attributeFilter: ['title']});
  };
  if (document.body) go(); else document.addEventListener('DOMContentLoaded', go);
})();

function explainWhatWasDrawn(where) {
  var host = where || document;
  Array.prototype.forEach.call(host.querySelectorAll('[title]'), function (one) {
    if (one.closest && one.closest('.sethelp')) return;
    if (one.dataset.explains) {
      var said = one.getAttribute('title');
      one.removeAttribute('title');
      if (said) one._explainHtml = '<div>' + richText(said) + '</div>';
      return;
    }
    explain(one, one.getAttribute('title'));
  });
}

/** A whole sentence of text for markup, escaped. */
function htmlText(t) {
  return String(t === undefined || t === null ? '' : t).replace(/[&<>"']/g, function (c) {
    return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
  });
}

/** A key/value table, the label column as wide as its longest label. */
function kvTable(pairs) {
  var t = el('table', 'plain tight');
  var b = el('tbody');
  pairs.forEach(function (p) {
    if (!p) return;
    var tr = el('tr');
    tr.appendChild(el('td', 'muted', p[0]));
    var td = el('td', p[2] || '');
    if (p[1] && p[1].nodeType) td.appendChild(p[1]); else td.textContent = p[1] === undefined
      || p[1] === null || p[1] === '' ? '–' : String(p[1]);
    tr.appendChild(td);
    b.appendChild(tr);
  });
  t.appendChild(b);
  return t;
}

/** A field of a form inside a popup: a label, the box, the words under it. */
var FORM_FIELD_N = 0;
function formField(label, input, says) {
  var item = el('div', 'set-item');
  var l = el('label', '', label);
  /* The label names its box: a click on it lands in the box, and a screen
     reader says what the box is (1.0.15). A switch is a label of its own
     around a checkbox; that checkbox is what the name points at. */
  var target = input && input._input ? input._input : input;
  if (target && target.nodeType === 1 && /^(INPUT|SELECT|TEXTAREA)$/.test(target.tagName)) {
    if (!target.id) target.id = 'ff-' + (++FORM_FIELD_N);
    l.htmlFor = target.id;
  }
  item.appendChild(l);
  item.appendChild(input);
  if (says) item.appendChild(saysBlock(says));
  return item;
}
/* A code as somebody typed it, read as the digits meant (as otp 1.0.227) - as the server reads it:
   spaces and dashes of every kind between the digits, the Czech row without Shift, full-width
   digits. Checked here before sending, so "1234 5678" or "123-456" is not refused as
   "digits only" while the server takes it. */
var CODE_CZ = {'+': '1', 'ě': '2', 'š': '3', 'č': '4', 'ř': '5', 'ž': '6', 'ý': '7', 'á': '8', 'í': '9', 'é': '0',
  'Ě': '2', 'Š': '3', 'Č': '4', 'Ř': '5', 'Ž': '6', 'Ý': '7', 'Á': '8', 'Í': '9', 'É': '0'};
function codeTyped(s) {
  s = String(s || '');
  try { s = s.normalize('NFC'); } catch (e) { /* old browser: as typed */ }
  var out = '';
  for (var i = 0; i < s.length; i++) {
    var ch = s.charAt(i), n = ch.charCodeAt(0);
    if (/\s/.test(ch) || /[\u002d\u00ad\u058a\u05be\u1806\u2010-\u2015\u2212\u2e3a\u2e3b\u301c\u30a0\ufe58\ufe63\uff0d\u200b]/.test(ch)) continue;
    if (CODE_CZ[ch]) { out += CODE_CZ[ch]; continue; }
    if (n >= 0xff10 && n <= 0xff19) { out += String(n - 0xff10); continue; }
    out += ch;
  }
  return out;
}
function textBox(value, placeholder, cls) {
  var i = el('input', cls || '');
  i.type = 'text';
  i.value = value === undefined || value === null ? '' : String(value);
  if (placeholder) i.placeholder = placeholder;
  i.autocomplete = 'off';
  i.spellcheck = false;
  return i;
}
/** A box for a secret: typed unseen, never offered to a password manager
    as something to remember (1.0.15). `_show()` turns it into plain text. */
function secretBox(value, placeholder, cls) {
  return maskBox(value, placeholder, cls);
}
/** A password or a secret as isemon shows one (1.0.22): dots, and its last
    two characters in clear, so "the one I set" can be told from a typing
    mistake. One that is kept comes from the daemon already as dots and its
    last two; one typed here is masked the same way as it is typed. `value`
    is the real text, whatever the box shows. `_show()` shows it whole. */
var MASK_PROTO = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
function maskShown(real) {
  real = String(real || '');
  if (!real || real.charAt(0) === '\u2022') return real;
  /* Being typed (1.0.124): dots only. The last two characters show only on
     one that is kept - it comes from the daemon as dots and its last two. */
  return new Array(real.length + 1).join('\u2022');
}
function maskBox(value, placeholder, cls, keepLines) {
  /* keepLines: a secret of several lines (a private key pasted in) keeps
     them - still shown as dots only. */
  var i = textBox('', placeholder, cls);
  i.autocomplete = 'off';
  i.setAttribute('data-lpignore', 'true');
  i.setAttribute('data-1p-ignore', 'true');
  i.classList.add('masked');
  var real = '', open = false;
  var paint = function (caret) {
    MASK_PROTO.set.call(i, open ? real : maskShown(real));
    if (caret !== undefined && document.activeElement === i) {
      try { i.setSelectionRange(caret, caret); } catch (e) { }
    }
  };
  Object.defineProperty(i, 'value', {
    configurable: true,
    get: function () { return real; },
    set: function (v) { real = v === null || v === undefined ? '' : String(v); paint(); }
  });
  var changed = function (caret) {
    paint(caret);
    i.dispatchEvent(new Event('input', {bubbles: true}));
  };
  /* A letter put together from more keys (1.0.208): a dead key (ď, ň, ť, Ě),
     Android's keyboards, an IME. Its typing cannot be stopped - it went into
     the dots, was taken for the browser filling the box in, and everything
     typed before was lost: the wrong password saved, under dots. Let through
     unseen (the text made transparent), and put in where the caret was. */
  var comp = null;
  i.addEventListener('compositionstart', function () {
    if (open) return;
    if (real.charAt(0) === '\u2022') { real = ''; paint(0); }
    comp = {a: i.selectionStart || 0, z: i.selectionEnd || 0, base: real};
    i.style.color = 'transparent';
  });
  i.addEventListener('compositionend', function (e) {
    if (open || !comp) return;
    var data = String(e.data || '').replace(/[\r\n]+/g, '');
    var c = comp; comp = null;
    i.style.color = '';
    real = c.base.slice(0, c.a) + data + c.base.slice(c.z);
    changed(c.a + data.length);
  });
  i.addEventListener('beforeinput', function (e) {
    if (open) return;
    var a = i.selectionStart, z = i.selectionEnd, t = e.inputType || '';
    if (a === null) return;
    if (comp || e.isComposing || t === 'insertCompositionText') return;
    e.preventDefault();
    /* What was kept is dots: anything typed into it starts it afresh. */
    if (real.charAt(0) === '\u2022') { real = ''; a = z = 0; }
    var data = e.data;
    if (data === null && e.dataTransfer) data = e.dataTransfer.getData('text/plain');
    if (t.indexOf('insert') === 0) {
      if (t === 'insertLineBreak' || t === 'insertParagraph') return;
      data = keepLines ? String(data || '').replace(/\r\n?/g, '\n') : String(data || '').replace(/[\r\n]+/g, '');
      real = real.slice(0, a) + data + real.slice(z);
      changed(a + data.length);
    } else if (t.indexOf('delete') === 0) {
      if (a === z) {
        if (/Backward/.test(t)) a = /Word|Line/.test(t) ? 0 : Math.max(0, a - 1);
        else z = /Word|Line/.test(t) ? real.length : Math.min(real.length, z + 1);
      }
      real = real.slice(0, a) + real.slice(z);
      changed(a);
    }
  });
  /* Whatever got in without being typed - filled in by the browser -
     is taken as it is. */
  i.addEventListener('input', function (e) {
    if (!e.isTrusted || open) { if (open) real = MASK_PROTO.get.call(i); return; }
    if (comp || e.isComposing) return;
    var shown = MASK_PROTO.get.call(i);
    if (shown !== maskShown(real)) { real = shown.replace(/^\u2022+/, ''); paint(); }
  });
  /* Pressed, a kept one is chosen whole: what is typed replaces it. */
  i.addEventListener('focus', function () {
    /* Still the kept one when the timer comes (typed into at once, the first
       letters were chosen whole and replaced by the next). */
    if (real.charAt(0) === '\u2022') setTimeout(function () { try { if (real.charAt(0) === '\u2022') i.select(); } catch (e) { } }, 0);
  });
  i.addEventListener('copy', function (e) { e.preventDefault(); });
  i.addEventListener('cut', function (e) { e.preventDefault(); });
  i._show = function () { open = true; paint(); };
  /* ...and hidden again (its eye, maskEye) - what was typed meanwhile is kept. */
  i._hide = function () { if (open) real = MASK_PROTO.get.call(i); open = false; paint(); };
  i._open = function () { return open; };
  real = value === null || value === undefined ? '' : String(value);
  paint();
  return i;
}
/** A masked box with its eye: pressed, what is typed is seen; pressed again, dots. The box
    keeps the focus and the caret where they were. formField's label still names the box. */
function maskEye(box) {
  var wrap = el('div', 'mask-eye');
  wrap.appendChild(box);
  var eye = el('button', 'mask-eye-btn');
  eye.type = 'button';
  eye.tabIndex = -1;                           /* Tab goes from box to box, not to each eye */
  var say = function () {
    var open = box._open && box._open();
    var words = open ? 'Hide it' : 'Show it';
    eye.innerHTML = iconMarkup(open ? 'eyeoff' : 'eye', 16);
    explain(eye, words);                       /* the page's own panel, its words read fresh */
    eye.setAttribute('aria-label', (typeof i18nText === 'function' && i18nText(words)) || words);
    /* pointed at as it changes: the panel says the new words at once */
    if (eye.matches && eye.matches(':hover')) eye.dispatchEvent(new Event('mouseenter'));
    eye.setAttribute('aria-pressed', open ? 'true' : 'false');
    wrap.classList.toggle('open', !!open);
  };
  eye.addEventListener('mousedown', function (e) { e.preventDefault(); });   /* the focus stays */
  eye.onclick = function () {
    var at = box.selectionStart;
    if (box._open && box._open()) box._hide(); else if (box._show) box._show();
    say();
    if (document.activeElement === box && at !== null) {
      try { box.setSelectionRange(at, at); } catch (e) { }
    }
  };
  say();
  wrap.appendChild(eye);
  wrap._input = box;
  return wrap;
}

/* ---- a person's own new password (1.0.98) ------------------------------------
   One form wherever somebody changes their OWN password - Your account, the password to
   choose first, the enrolment pages: the one they have now, the new one and the new one
   again; side by side on a wide screen, one under the other on a phone; each box with its
   eye. What the new one still lacks is said under it as it is typed - the rules of the
   accounts of these pages (password_problem: 8 characters at least, 200 at most), and not
   the one they have now; under the one typed again, whether it is the same. The button
   is pressed only when all is right; Enter in any box presses it then. The daemon checks
   every one of these again and its refusal is said under the boxes, in words.
   o: {oldLabel, words, icon, go({old, new, again}) -> a promise, more: [buttons after it]} */
var PW_MIN = 8, PW_MAX = 200;
function pwChangeForm(host, o) {
  o = o || {};
  var form = el('div', 'pwc');
  var grid = el('div', 'pwc-grid');
  var old = maskBox('', '', 'mono'), nw = maskBox('', '', 'mono'), again = maskBox('', '', 'mono');
  old.classList.add('pwc-old'); nw.classList.add('pwc-new'); again.classList.add('pwc-again');
  var hNew = el('ul', 'pwc-hints'), hAgain = el('ul', 'pwc-hints');
  hNew.setAttribute('aria-live', 'polite'); hAgain.setAttribute('aria-live', 'polite');
  grid.appendChild(formField(o.oldLabel || 'The password you have now', maskEye(old)));
  var fNew = formField('The new password', maskEye(nw));
  fNew.appendChild(hNew);
  grid.appendChild(fNew);
  var fAgain = formField('The new password again', maskEye(again));
  fAgain.appendChild(hAgain);
  grid.appendChild(fAgain);
  form.appendChild(grid);
  var said = el('p', 'said pwc-said');
  said.setAttribute('role', 'alert');
  said.hidden = true;
  form.appendChild(said);
  var row = el('div', 'btnrow pwc-row');
  var go = cmdButton(o.words || 'Change the password', o.icon || 'lock', 'primary pwc-go');
  row.appendChild(go);
  (o.more || []).forEach(function (b) { row.appendChild(b); });
  form.appendChild(row);
  host.appendChild(form);
  var working = false;
  /* One line: a mark (a tick, a cross, or a dot while there is nothing to say yet) and words. */
  var line = function (ul, state, words) {
    var li = el('li', 'pwc-hint ' + state);
    var mark = el('span', 'pwc-mark');
    if (state === 'ok') mark.innerHTML = iconMarkup('check', 13);
    else if (state === 'bad') mark.innerHTML = iconMarkup('close', 13);
    li.appendChild(mark);
    li.appendChild(el('span', '', words));
    ul.appendChild(li);
    return state;
  };
  var check = function () {
    var c = old.value, n = nw.value, a = again.value, states = [];
    clear(hNew); clear(hAgain);
    states.push(line(hNew, !n ? 'wait' : (n.length >= PW_MIN ? 'ok' : 'bad'),
      'At least ' + PW_MIN + ' characters' + (n && n.length < PW_MIN ? ' (' + n.length + ' now)' : '')));
    if (n.length > PW_MAX) states.push(line(hNew, 'bad', 'At most ' + PW_MAX + ' characters'));
    states.push(line(hNew, !n || !c ? 'wait' : (n !== c ? 'ok' : 'bad'), 'Not the same as the one you have now'));
    /* typed again, and still on the way there: nothing wrong yet */
    states.push(line(hAgain, !a || (a.length < n.length && n.indexOf(a) === 0) ? 'wait'
      : (a === n ? 'ok' : 'bad'), a && a !== n && n.indexOf(a) !== 0 ? 'Not the same as the new one' : 'The same as the new one'));
    var ready = !!c && states.every(function (x) { return x === 'ok'; });
    form.classList.toggle('ready', ready);
    go.disabled = working || !ready;
    return ready;
  };
  [old, nw, again].forEach(function (x) {
    x.addEventListener('input', function () { said.hidden = true; check(); });
    /* Enter changes it when all is right, and otherwise goes to the box that is not (1.0.80) */
    x.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      e.preventDefault();
      if (check()) { go.click(); return; }
      var first = !old.value ? old : (nw.value.length < PW_MIN || nw.value === old.value || nw.value.length > PW_MAX ? nw : again);
      first.focus();
    });
  });
  go.onclick = function () {
    if (working || !check()) return;
    working = true;
    busy(go, true);
    said.hidden = true;
    MODAL_TYPED = 0;                   /* what was typed is being used: closed after, not asked */
    Promise.resolve(o.go({old: old.value, 'new': nw.value, again: again.value}, go)).then(function () {
      working = false;
      busy(go, false);
      check();
    }, function (e) {
      working = false;
      busy(go, false);
      said.className = 'said bad pwc-said';
      said.textContent = String((e && e.message) || e);
      said.hidden = false;
      check();
    });
  };
  check();
  return {old: old, nw: nw, again: again, go: go, said: said,
          focus: function () { setTimeout(function () { old.focus(); }, 60); }};
}

function selectBox(pairs, value) {
  var s = el('select');
  pairs.forEach(function (p) {
    var o = el('option', '', p[1]);
    o.value = p[0];
    s.appendChild(o);
  });
  s.value = String(value === undefined || value === null ? '' : value);
  return s;
}
function switchBox(on) {
  var wrap = el('label', 'sw');
  var input = document.createElement('input');
  input.type = 'checkbox';
  input.checked = !!on && String(on) !== '0';
  /* What it was drawn with is its default (1.0.23): a switch drawn on is not an
     edit the page carries over a redraw - a target switched off in its list came
     back on, as if somebody had just turned it on. */
  input.defaultChecked = input.checked;
  wrap.appendChild(input);
  wrap.appendChild(el('span', 'knob'));
  wrap._get = function () { return input.checked ? 1 : 0; };
  wrap._input = input;
  return wrap;
}

/** The language picker: the person's own choice, kept where the page says. */
function langWords(code) {
  var one = (window.ACME_LANGS || []).filter(function (l) { return l.code === code; })[0];
  return one ? one.name : code;
}

/* Every icon a button was given by its `data-icon` in the markup, put on. */
function dressButtons(where) {
  Array.prototype.forEach.call((where || document).querySelectorAll('[data-icon]'),
    function (b) {
      if (b.dataset.dressed) return;
      b.dataset.dressed = '1';
      /* A count chip inside a tab goes back on after the icon rewrote it. */
      var keep = Array.prototype.slice.call(b.querySelectorAll('.count, .me-name, .nav-badge'));
      keep.forEach(function (k) { k.remove(); });
      var words = b.textContent.trim();
      if (keep.length && keep[0].classList.contains('me-name')) {
        setButtonIcon(b, b.dataset.icon, '');
      } else {
        setButtonIcon(b, b.dataset.icon, b.dataset.icon === 'close' ? '' : words);
      }
      keep.forEach(function (k) { b.appendChild(k); });
    });
}


/* ---- 1.0.17: which long cards may take the whole window (from isemon) ----
   A card whose rows scroll inside it is the right shape for a list of a
   hundred thousand events: the search box and the pager stay where somebody
   left them. It is the wrong shape when another card is under it on the same
   page, because a card capped to the window puts that one below the fold for
   ever. The markup says which cards are long (`data-hold`); this says which
   of them may hold: only where the card is alone on its page - a card marked
   `aside` (the daemon's own log) is not counted, and stays reachable. Run
   once and again whenever a page is shown. */
function holdTheTallOnes() {
  Array.prototype.forEach.call(document.querySelectorAll('.holds-one'), function (one) {
    one.classList.remove('holds-one', 'has-aside');
  });
  Array.prototype.forEach.call(document.querySelectorAll('[data-hold]'), function (card) {
    var panel = card.closest ? card.closest('.panel') : null;
    var alone = true, aside = false;
    if (panel) {
      var cards = panel.querySelectorAll('.card.full');
      var others = Array.prototype.filter.call(cards, function (one) {
        return one !== card && !card.contains(one) && !isTuckedAway(one)
          && !(one.classList.contains('admin-only') && !window.ADMIN)
          && !(one.classList.contains('fulladmin-only') && !window.ADMIN);
      });
      aside = others.some(function (one) { return one.classList.contains('aside'); });
      alone = others.every(function (one) { return one.classList.contains('aside'); });
    }
    card.classList.toggle('held', alone);
    if (!alone || isTuckedAway(card)) return;
    for (var up = card.parentNode; up && up !== panel; up = up.parentNode) {
      if (up.classList) up.classList.add('holds-one');
    }
    if (panel) { panel.classList.add('holds-one'); panel.classList.toggle('has-aside', aside); }
    fitTheNotes(card);
  });
}
/** A paragraph of explanation cut to two lines, the rest one press away. */
function fitTheNotes(card) {
  Array.prototype.forEach.call(card.children, function (note) {
    if (!note.classList || !note.classList.contains('note')) return;
    if (!note.dataset.cuts) {
      note.dataset.cuts = '1';
      note.onclick = function () {
        note.classList.toggle('open');
        note.classList.toggle('cut', !note.classList.contains('open')
                              && note.scrollHeight > note.clientHeight + 2);
      };
    }
    if (!note.classList.contains('open')) note.classList.toggle('cut', note.scrollHeight > note.clientHeight + 2);
  });
}
function isTuckedAway(node) {
  for (var up = node; up && up.nodeType === 1; up = up.parentNode) {
    if (up.hidden) return true;
  }
  return false;
}
window.addEventListener('resize', function () {
  clearTimeout(window._heldSoon);
  window._heldSoon = setTimeout(function () { if (typeof holdTheTallOnes === 'function') holdTheTallOnes(); }, 120);
});

/* ==========================================================================
   Offering as one types (1.0.19, isemon's qSuggest)
   ==========================================================================
   Under a search box: the fields of the list as `field:`, and once a field
   is typed, what it holds, busiest first. Under a box for a person: people
   from the directory. ↑ ↓ choose,
   Tab or Enter take, Esc closes. What the box does when somebody types, it
   does when something is taken. */
function suggestBox(input) {
  var wrap = el('div', 'qs-wrap');
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  if (input.style.flex) { wrap.style.flex = input.style.flex; input.style.flex = ''; }
  if (input.style.minWidth) { wrap.style.minWidth = input.style.minWidth; input.style.minWidth = ''; }
  /* its width limits the box with its funnel, not the box alone (1.0.25) */
  if (input.style.maxWidth) { wrap.style.maxWidth = input.style.maxWidth; input.style.maxWidth = ''; wrap.style.width = '100%'; }
  if (input.style.width) { wrap.style.width = input.style.width; input.style.width = ''; }
  /* The list floats over the page, not inside the box's own card: in a
     popup that scrolls, a list inside it was cut to a sliver with
     scrollbars of its own (1.0.20). It is placed under the box each time
     it opens, and follows it while anything scrolls. */
  var drop = el('div', 't-suggest qs-drop qs-float');
  drop.hidden = true;
  drop._input = input;
  document.body.appendChild(drop);
  var said = el('div', 'qs-said');
  said.hidden = true;
  wrap.appendChild(said);
  input.setAttribute('autocomplete', 'off');
  input.setAttribute('spellcheck', 'false');
  var place = function () {
    if (drop.hidden) return;
    var r = input.getBoundingClientRect();
    var below = window.innerHeight - r.bottom - 12, above = r.top - 12;
    var up = below < 220 && above > below;
    drop.style.minWidth = r.width + 'px';
    /* kept on the screen by its real width (1.0.93): a list wider than the box - up to
       720 px - beside a small box on the right ran off it */
    var w = Math.max(drop.offsetWidth || 0, r.width, 320);
    drop.style.left = Math.max(8, Math.min(r.left, window.innerWidth - w - 8)) + 'px';
    drop.style.maxHeight = Math.max(160, Math.min(440, up ? above : below)) + 'px';
    /* 'auto', never '' (1.0.35): emptied, the stylesheet's own top of 100%
       came back, and a list that had to open upwards - from a box low in a
       popup - was pushed below the screen. */
    if (up) { drop.style.top = 'auto'; drop.style.bottom = (window.innerHeight - r.top + 4) + 'px'; }
    else { drop.style.bottom = 'auto'; drop.style.top = (r.bottom + 4) + 'px'; }
  };
  /* Taken off again once the box is gone from the page (1.0.57): every
     token window added two that stayed for good, holding the window. */
  var onMove = function () {
    if (!input.isConnected) {
      window.removeEventListener('scroll', onMove, true);
      window.removeEventListener('resize', onMove);
      return;
    }
    place();
  };
  window.addEventListener('scroll', onMove, true);
  window.addEventListener('resize', onMove);
  return {wrap: wrap, drop: drop, said: said, place: place};
}
document.addEventListener('keydown', function (e) { if (e.key === 'Tab') window.SUGGEST_TAB_AT = Date.now(); }, true);
/* opts.button (1.0.25): a search box's fields - opened only by its funnel at the
   right of the box (or Ctrl+Space), never by itself; once open, it follows what is typed.
   Without it (a person's name) it opens as one types, as before. */
function suggestEngine(input, box, offer, foot, opts) {
  opts = opts || {};
  var st = {items: [], at: -1, moved: false, asked: 0, hold: false, typed: false,
            /* a box that comes already filled in is as good as picked */
            taken: input.value ? input.value : null};
  function close() {
    box.drop.hidden = true;
    box.wrap.classList.remove('qs-open');
    st.items = []; st.at = -1; st.moved = false;
  }
  function mark(n) {
    st.at = n;
    Array.prototype.forEach.call(box.drop.querySelectorAll('.t-sug'), function (r, i) {
      r.classList.toggle('on', i === n);
      if (i === n && r.scrollIntoView) r.scrollIntoView({block: 'nearest'});
    });
  }
  function draw(title, items, about) {
    clear(box.drop);
    if (document.activeElement !== input) { box.drop.hidden = true; st.items = []; return; }
    st.items = items; st.at = items.length ? 0 : -1; st.moved = false;
    if (!items.length) { close(); return; }
    var head = el('div', 't-sug-head', title);
    if (about) { head.appendChild(document.createTextNode(' — ')); head.appendChild(el('span', '', about)); }
    box.drop.appendChild(head);
    items.forEach(function (it, n) {
      var row = el('div', 't-sug' + (n === 0 ? ' on' : ''));
      row.appendChild(noI18n(el('span', 't-sug-val' + (it.mono === false ? '' : ' mono'), it.show)));
      var note = el('span', 't-sug-note', it.note || '');
      if (it.data) noI18n(note);
      if (it.ex) { note.appendChild(document.createTextNode(' ')); note.appendChild(noI18n(el('span', 'mono qs-ex', it.ex))); }
      row.appendChild(note);
      row.appendChild(el('span', 't-sug-n', it.n ? num(it.n) : (it.tag || '')));
      row.onmousedown = function (e) { e.preventDefault(); take(n); };
      row.onmousemove = function () { mark(n); };
      box.drop.appendChild(row);
    });
    if (typeof hideHelp === 'function') hideHelp();
    if (foot) box.drop.appendChild(foot());
    box.drop.hidden = false;
    box.place();
    box.wrap.classList.add('qs-open');
  }
  function take(n) {
    var it = st.items[n];
    if (!it) return;
    var text = input.value;
    var before = text.slice(0, it.from), after = text.slice(it.to);
    var put = it.put, at = before.length + put.length;
    if (it.done && it.space !== false && !/^\s/.test(after)) { put += ' '; at += 1; }
    input.value = before + put + after.replace(/^"/, '');
    input.focus();
    try { input.setSelectionRange(at, at); } catch (e) { /* not a text box */ }
    close();
    /* Something whole was picked: nothing is offered again until the box
       is typed in or emptied - not when it is clicked or comes back into
       focus (1.0.22). */
    st.taken = it.done ? input.value : null;
    input.dispatchEvent(new Event('input', {bubbles: true}));
    if (it.picked) it.picked();
    if (!it.done) ask();
  }
  function ask() {
    if (st.hold || document.activeElement !== input) return;
    if (st.taken !== null && st.taken !== undefined && input.value === st.taken) return;
    var mine = ++st.asked;
    Promise.resolve(offer(st)).then(function (got) {
      if (mine !== st.asked) return;
      if (!got) { close(); return; }
      draw(got.title, got.items, got.about);
    }).catch(function () { close(); });
  }
  var soon = debounce(ask, 140);
  input.addEventListener('input', function () {
    if (st.taken !== null && st.taken !== undefined && input.value !== st.taken) st.taken = null;
    if (opts.button && box.drop.hidden) return;         /* closed: stays closed */
    st.forced = false;
    st.hold = false; soon();
  });
  if (opts.button) {
    var fb = document.createElement('button');
    fb.type = 'button';
    fb.className = 'qs-funnel';
    fb.innerHTML = iconMarkup('funnel', 15);
    var fbWords = 'The fields to search by (Ctrl+Space)';
    fbWords = typeof i18nText === 'function' ? (i18nText(fbWords) || fbWords) : fbWords;
    fb.title = fbWords;
    fb.setAttribute('aria-label', fbWords);
    /* the box keeps the caret: pressed, the list opens (or closes) under it */
    fb.addEventListener('mousedown', function (e) { e.preventDefault(); });
    fb.addEventListener('click', function (e) {
      e.preventDefault();
      if (!box.drop.hidden) { close(); return; }
      if (document.activeElement !== input) input.focus();
      st.hold = false;
      st.taken = null;
      st.forced = true;
      ask();
    });
    box.wrap.appendChild(fb);
    box.wrap.classList.add('qs-has-funnel');
  } else {
    /* Opened by a person (1.0.25): clicked into, reached by Tab, or typed in - not
       by a popup that puts the caret in its first box as it opens. */
    input.addEventListener('focus', function () {
      if (Date.now() - (window.SUGGEST_TAB_AT || 0) < 700) { st.hold = false; soon(); }
    });
    input.addEventListener('click', function () { st.hold = false; soon(); });
  }
  input.addEventListener('blur', function () { setTimeout(close, 150); });
  input.addEventListener('keydown', function (e) {
    var open = !box.drop.hidden && st.items.length;
    /* Ctrl+Space opens it (and closes it again), as the funnel does (1.0.25) */
    if (e.ctrlKey && (e.key === ' ' || e.code === 'Space')) {
      e.preventDefault();
      if (!box.drop.hidden) { close(); return; }
      st.hold = false; st.taken = null; st.forced = true; ask(); return;
    }
    if (!open) return;
    if (e.key === 'ArrowDown') { e.preventDefault(); st.moved = true; mark(Math.min(st.items.length - 1, st.at + 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); st.moved = true; mark(Math.max(0, st.at - 1)); }
    else if (e.key === 'Tab' && (st.moved || st.typed)) { e.preventDefault(); take(st.at < 0 ? 0 : st.at); }
    else if (e.key === 'Enter' && st.moved) { e.preventDefault(); e.stopImmediatePropagation(); take(st.at); }
    else if (e.key === 'Enter') { st.hold = true; close(); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); }
  }, true);
  return {close: close, ask: ask};
}

/** Where the caret is in `field:value` text: the term it is in, and the
    field and the value typed so far where it is one. */
function qCaret(input, known) {
  var text = input.value, at = input.selectionStart || 0, start = 0, inQuote = false;
  for (var i = 0; i < at; i += 1) {
    var c = text[i];
    if (c === '"') inQuote = !inQuote;
    else if (!inQuote && (c === ' ' || c === '(' || c === ')')) start = i + 1;
  }
  var end = at;
  while (end < text.length && !/[\s()]/.test(text[end])) end += 1;
  var term = text.slice(start, at);
  var lead = /^[-!]/.test(term) ? term[0] : '';
  var body = term.slice(lead.length);
  var out = {start: start, end: end, lead: lead, body: body};
  var m = body.match(/^([A-Za-z_][\w.-]*)(!=|>=|<=|[:~=<>])(.*)$/);
  if (m && known[m[1].toLowerCase()]) {
    out.field = m[1].toLowerCase();
    out.op = m[2];
    var v = m[3];
    out.valueAt = start + lead.length + m[1].length + m[2].length;
    if (v.charAt(0) === '"') { out.quoted = true; v = v.slice(1); out.valueAt += 1; }
    var comma = out.quoted ? -1 : v.lastIndexOf(',');
    if (comma >= 0) { out.valueAt += comma + 1; v = v.slice(comma + 1); }
    out.typed = v.replace(/"$/, '');
  }
  return out;
}

var Q_FIELDS = {};
/** A list's search box, as isemon's: `field:value` offered and narrowed as
    one types. `list` is the daemon's name for the list; `extra()` gives what
    else narrows the values (the window of hours). Returns {said(words)}. */
function qSuggest(input, list, extra) {
  if (!input || input._qs) return input && input._qs;
  var box = suggestBox(input);
  var me = {said: function (words) {
    box.said.textContent = words || '';
    box.said.hidden = !words;
    input.classList.toggle('qs-bad', !!words);
  }};
  input._qs = me;
  var fields = function () {
    if (Q_FIELDS[list]) return Promise.resolve(Q_FIELDS[list]);
    return api('suggest&list=' + list).then(function (d) { Q_FIELDS[list] = d.fields || []; return Q_FIELDS[list]; });
  };
  var foot = function () {
    var f = el('div', 't-sug-foot');
    [['field:a,b', 'any of them'], ['-field:value', 'not'], ['*', 'anything'], ['field~part', 'contains'],
     ['(a OR b)', 'either']].forEach(function (p) {
      f.appendChild(noI18n(el('code', 'qs-syn', p[0])));
      f.appendChild(el('span', 'qs-syn-says', p[1]));
    });
    f.appendChild(el('span', '', 'Ctrl+Space opens · ↑ ↓ and Tab or Enter take one · Esc closes'));
    return f;
  };
  suggestEngine(input, box, function (st) {
    return fields().then(function (all) {
      var known = {};
      all.forEach(function (f) { known[f[0]] = f; });
      var where = qCaret(input, known);
      if (where.field) {
        st.typed = true;
        if (/^[<>]/.test(where.op) || /^[<>]/.test(where.typed || '')) return null;
        var more = extra ? extra() : '';
        return api('suggest&list=' + list + '&field=' + encodeURIComponent(where.field)
                   + '&typed=' + encodeURIComponent(where.typed || '') + (more ? '&' + more : '')).then(function (d) {
          var items = (d.values || []).map(function (v) {
            var quoted = /[\s(),"]/.test(v.val) || where.quoted;
            return {show: v.val, n: v.n, data: true,
                    put: quoted ? '"' + String(v.val).replace(/"/g, '') + '"' : v.val,
                    from: where.valueAt - (where.quoted ? 1 : 0), to: where.end, done: true};
          });
          return {title: 'What ' + where.field + ' holds, most first', items: items.slice(0, 30),
                  about: (known[where.field] || [])[1]};
        });
      }
      var typed = where.body.toLowerCase();
      st.typed = !!typed;
      /* opened by the funnel over a word that is no field: every field */
      if (st.forced && typed && (/["]/.test(typed) || /[^a-z_-]/.test(typed) ||
                                 !all.some(function (f) { return f[0].indexOf(typed) >= 0; }))) {
        /* the word stays: a field is put after it */
        var endAt = input.selectionEnd || input.value.length;
        where = {start: endAt, end: endAt, body: '',
                 lead: /\S$/.test(input.value.slice(0, endAt)) ? ' ' : ''};
        typed = '';
      }
      if (/["]/.test(typed) || /[^a-z_-]/.test(typed)) return null;
      var items = [];
      var one = function (f) {
        items.push({show: f[0] + ':', note: f[1], ex: f[2] || '', put: where.lead + f[0] + ':',
                    from: where.start, to: where.end, done: false});
      };
      all.forEach(function (f) { if (!typed || f[0].indexOf(typed) === 0) one(f); });
      all.forEach(function (f) { if (typed && f[0].indexOf(typed) > 0) one(f); });
      return {title: typed ? 'Fields' : 'Fields - or type a word to find it anywhere', items: items};
    });
  }, foot, {button: true});
  return me;
}

/* --------------------------------------------------------------------------
   The same words over a list the page holds itself (1.0.24): Sources,
   Validation, Targets, the records of the DNS server, a module to pick... -
   read exactly as the daemon reads a list's search box (engine ListQuery):
   words alone are found anywhere; besides them `field:value`, `field:a,b`,
   `-field:value`, `field~part`, `*`, `field:>2`, `field:1-5`, (a OR b), NOT.
   spec: {fields: [[name, says, example, kind]] (kind text | num | ok | list),
          value(row, field) -> a value or a list of them, words(row) -> text}
   -------------------------------------------------------------------------- */
var Q_TOKEN = /\s*(\(|\)|[-!]?(?:[A-Za-z_][\w.]*(?:!=|>=|<=|[:~=<>]))?(?:"[^"]*"?|[^\s()"]+)|"[^"]*"?)/g;
var Q_TERM = /^([-!]?)([A-Za-z_][\w]*)(!=|>=|<=|[:~=<>])([\s\S]*)$/;
function qWild(low) {
  return new RegExp('^' + low.split('*').map(function (p) { return p.replace(/[.+?^${}()|[\]\\]/g, '\\$&'); }).join('.*') + '$', 'i');
}
/** Two versions number by number, as far as the shorter one goes: 9.19 holds 9.19.1, and
    9.10 is 9.10.1's. -1, 0, 1. */
function qVerCmp(a, b) {
  var x = String(a).split('.'), y = String(b).split('.');
  for (var i = 0; i < Math.min(x.length, y.length); i++) {
    var d = Number(x[i]) - Number(y[i]);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
function qOneMatch(kind, op, item, have, name) {
  var low = String(item).toLowerCase();
  var cmp = (op === ':' || op === '=') && low.match(/^(>=|<=|>|<)\s*([\s\S]+)$/);
  if (cmp) { op = cmp[1]; low = cmp[2]; }
  var vals = Array.isArray(have) ? have : [have];
  if (kind === 'num') {
    var rng = low.match(/^(-?[\d.]+)\s*-\s*(-?[\d.]+)$/);
    var n = Number(low);
    if (!rng && !/^-?[\d.]+$/.test(low)) throw new Error(name + ' is a number - "' + item + '" is not one');
    return vals.some(function (v) {
      if (v === null || v === undefined || v === '') return false;
      var x = Number(v);
      if (rng) return x >= Number(rng[1]) && x <= Number(rng[2]);
      return {'>': x > n, '<': x < n, '>=': x >= n, '<=': x <= n}[op] !== undefined ? {'>': x > n, '<': x < n, '>=': x >= n, '<=': x <= n}[op] : x === n;
    });
  }
  if (/^[<>]/.test(op)) throw new Error('only a number can be more or less than something');
  if (kind === 'ok') {
    var want = {accept: 1, accepted: 1, right: 1, yes: 1, ok: 1, on: 1, reject: 0, rejected: 0, wrong: 0, no: 0, refused: 0, off: 0}[low];
    if (want === undefined) return false;
    return vals.some(function (v) { return (v === true || v === 1 || v === '1' || v === 'true' || v === 'on' || v === 'yes' ? 1 : 0) === want; });
  }
  return vals.some(function (v) {
    /* a range of versions (the Modules page: {vlo, vhi}): a version inside it, number by
       number - 9.15 within 9.10.1 - 9.19, 17.15 within 17.12 - 26.1 (1.0.96) */
    if (v && typeof v === 'object' && v.vlo !== undefined && op !== '~' && /^\d+(\.\d+)*$/.test(low)) {
      return qVerCmp(low, v.vlo) >= 0 && qVerCmp(low, v.vhi) <= 0;
    }
    var t = String(v === null || v === undefined ? '' : v).toLowerCase();
    if (op === '~') return t.indexOf(low) >= 0;
    if (low.indexOf('*') >= 0) return qWild(low).test(t);
    return t === low;
  });
}
/** The matcher of `text` over `spec`: function (row) -> true/false; throws an
    Error in words where the text does not read (as the daemon's ListQuery). */
function qMatcher(text, spec) {
  text = String(text || '').trim();
  var kinds = {};
  ((typeof spec.fields === 'function' ? spec.fields() : spec.fields) || []).forEach(function (f) { kinds[String(f[0]).toLowerCase()] = f[3] || 'text'; });
  var words = function (row) { return String(spec.words ? spec.words(row) : '').toLowerCase(); };
  if (!text) return function () { return true; };
  if (text.length > 2000) throw new Error('that search is too long - 2000 characters at most');
  var tokens = [], m;
  Q_TOKEN.lastIndex = 0;
  while ((m = Q_TOKEN.exec(text)) !== null) {
    if (m[0] === '') { Q_TOKEN.lastIndex += 1; continue; }
    if (m[1]) tokens.push(m[1]);
  }
  var field = function (t) { var x = Q_TERM.exec(t || ''); return x && kinds[x[2].toLowerCase()] ? x : null; };
  var word = function (w) { var lw = w.toLowerCase(); return function (row) { return words(row).indexOf(lw) >= 0; }; };
  if (!tokens.some(field)) {
    var all = word(text);
    return all;
  }
  var at = 0, topWords = [];
  var peek = function () { return tokens[at]; };
  var and = function (fs) { fs = fs.filter(Boolean); return fs.length ? function (r) { return fs.every(function (f) { return f(r); }); } : null; };
  var or = function (fs) { fs = fs.filter(Boolean); return fs.length ? function (r) { return fs.some(function (f) { return f(r); }); } : null; };
  var leaf = function (t, top) {
    var x = field(t);
    if (!x) {
      var lead = /^[-!]/.test(t) && t.length > 1 ? t[0] : '';
      var w = t.slice(lead.length).replace(/^"|"$/g, '');
      if (!w) return null;
      if (top && !lead) { topWords.push(t); return null; }
      var f = word(w);
      return lead ? function (r) { return !f(r); } : f;
    }
    var name = x[2].toLowerCase(), op = x[3], value = x[4];
    var quoted = value.charAt(0) === '"';
    value = value.replace(/^"|"$/g, '');
    if (value === '') return null;
    var neg = !!x[1] !== (op === '!=');
    var items = quoted ? [value] : value.split(',').filter(function (v) { return v.trim(); });
    if (!items.length) return null;
    var kind = kinds[name];
    var one = function (r) {
      var have = spec.value(r, name);
      return items.some(function (it) { return qOneMatch(kind, op, it.trim(), have, name); });
    };
    /* each item is read once now, so a bad number is said at once */
    if (kind === 'num') items.forEach(function (it) { qOneMatch(kind, op, it.trim(), [], name); });
    return neg ? function (r) { return !one(r); } : one;
  };
  var orP, andP, notP;
  notP = function (top) {
    var t = peek();
    if (t === 'NOT' || t === '!') { at += 1; var inner = notP(false); return inner ? function (r) { return !inner(r); } : null; }
    if (t === '(') {
      at += 1;
      var inn = orP(false);
      if (peek() !== ')') throw new Error('a bracket opened and never closed');
      at += 1;
      return inn;
    }
    if (t === ')') throw new Error('a closing bracket with nothing open before it');
    if (t === undefined) throw new Error('NOT, ! or a bracket with nothing after it');
    at += 1;
    return leaf(t, top);
  };
  andP = function (top) {
    var parts = [notP(top)];
    while ([undefined, ')', 'OR', '|', '||'].indexOf(peek()) < 0) {
      if (['AND', '&', '&&'].indexOf(peek()) >= 0) { at += 1; continue; }
      parts.push(notP(top));
    }
    return and(parts);
  };
  orP = function (top) {
    var parts = [andP(top)], alone = true;
    while (['OR', '|', '||'].indexOf(peek()) >= 0) {
      alone = false;
      at += 1;
      if (peek() === undefined || peek() === ')') throw new Error('OR with nothing after it');
      parts.push(andP(false));
    }
    if (!alone && top && topWords.length) throw new Error('a word on its own beside OR - write it as a field, or put the OR in brackets');
    return or(parts);
  };
  var node = orP(true);
  if (at < tokens.length) throw new Error('a closing bracket with nothing open before it');
  var ws = topWords.map(function (w) { return w.replace(/^"|"$/g, ''); }).filter(Boolean).map(word);
  return and([node].concat(ws)) || function () { return true; };
}
/** `rows` narrowed by what is typed in `input` over `spec`; what does not read is
    said under the box (and every row stays). */
function qFilter(input, spec, rows) {
  var qs = input && input._qs;
  try {
    var f = qMatcher(input ? input.value : '', spec);
    if (qs) qs.said('');
    return rows.filter(function (r) { try { return f(r); } catch (e) { return false; } });
  } catch (e) {
    if (qs) qs.said(e.message || String(e));
    return rows;
  }
}
/** A search box over a list the page holds, offering as isemon's (qSuggest):
    the fields as `field:` and, once a field is typed, what the rows hold of it,
    busiest first. spec as qMatcher, plus rows() -> the rows to count. */
function qLocal(input, spec) {
  if (!input || input._qs) return input && input._qs;
  var box = suggestBox(input);
  var me = {said: function (words) {
    box.said.textContent = words || '';
    box.said.hidden = !words;
    input.classList.toggle('qs-bad', !!words);
  }};
  input._qs = me;
  var foot = function () {
    var f = el('div', 't-sug-foot');
    [['field:a,b', 'any of them'], ['-field:value', 'not'], ['*', 'anything'], ['field~part', 'contains'],
     ['(a OR b)', 'either']].forEach(function (p) {
      f.appendChild(noI18n(el('code', 'qs-syn', p[0])));
      f.appendChild(el('span', 'qs-syn-says', p[1]));
    });
    f.appendChild(el('span', '', 'Ctrl+Space opens · ↑ ↓ and Tab or Enter take one · Esc closes'));
    return f;
  };
  suggestEngine(input, box, function (st) {
    var all = (typeof spec.fields === 'function' ? spec.fields() : spec.fields) || [];
    var known = {};
    all.forEach(function (f) { known[String(f[0]).toLowerCase()] = f; });
    var where = qCaret(input, known);
    if (where.field) {
      st.typed = true;
      var kind = (known[where.field] || [])[3] || 'text';
      if (kind === 'num' || /^[<>]/.test(where.op) || /^[<>]/.test(where.typed || '')) return Promise.resolve(null);
      var got = {};
      var want = String(where.typed || '').replace(/\*/g, '').toLowerCase();
      if (kind === 'ok') ['yes', 'no'].forEach(function (v) { if (!want || v.indexOf(want) === 0) got[v] = 0; });
      else (spec.rows ? spec.rows() : []).forEach(function (r) {
        var v = spec.value(r, where.field);
        (Array.isArray(v) ? v : [v]).forEach(function (one) {
          if (one === null || one === undefined || one === '') return;
          one = String(one);
          if (!want || one.toLowerCase().indexOf(want) >= 0) got[one] = (got[one] || 0) + 1;
        });
      });
      var vals = Object.keys(got).sort(function (a, b) {
        var pa = a.toLowerCase().indexOf(want) === 0 ? 0 : 1, pb = b.toLowerCase().indexOf(want) === 0 ? 0 : 1;
        return pa - pb || got[b] - got[a] || (a.toLowerCase() < b.toLowerCase() ? -1 : 1);
      });
      var items = vals.slice(0, 30).map(function (v) {
        var quoted = /[\s(),"]/.test(v) || where.quoted;
        return {show: v, n: got[v], data: true, put: quoted ? '"' + v.replace(/"/g, '') + '"' : v,
                from: where.valueAt - (where.quoted ? 1 : 0), to: where.end, done: true};
      });
      return Promise.resolve({title: 'What ' + where.field + ' holds, most first', items: items,
                              about: (known[where.field] || [])[1]});
    }
    var typed = where.body.toLowerCase();
    st.typed = !!typed;
    if (st.forced && typed && (/["]/.test(typed) || /[^a-z_-]/.test(typed) ||
                               !all.some(function (f) { return f[0].indexOf(typed) >= 0; }))) {
      var endAt2 = input.selectionEnd || input.value.length;
      where = {start: endAt2, end: endAt2, body: '',
               lead: /\S$/.test(input.value.slice(0, endAt2)) ? ' ' : ''};
      typed = '';
    }
    if (/["]/.test(typed) || /[^a-z_-]/.test(typed)) return Promise.resolve(null);
    var items2 = [];
    var one2 = function (f) {
      items2.push({show: f[0] + ':', note: f[1], ex: f[2] || '', put: where.lead + f[0] + ':',
                   from: where.start, to: where.end, done: false});
    };
    all.forEach(function (f) { if (!typed || f[0].indexOf(typed) === 0) one2(f); });
    all.forEach(function (f) { if (typed && f[0].indexOf(typed) > 0) one2(f); });
    return Promise.resolve({title: typed ? 'Fields' : 'Fields - or type a word to find it anywhere', items: items2});
  }, foot, {button: true});
  return me;
}

/** A box for a person's name: while a name is typed, the people in the
    directory (`opts.directory`, else the one administrators sign in
    against). `opts.picked(person)` hears what was taken. */
function personSuggest(input, opts) {
  if (!input || input._ps) return;
  opts = opts || {};
  var box = suggestBox(input);
  input._ps = true;
  suggestEngine(input, box, function (st) {
    var text = input.value.trim().toLowerCase();
    st.typed = !!text;
    var bare = text.indexOf('@') >= 0 ? text.slice(0, text.indexOf('@')) : text;
    if (bare.length < 2) return Promise.resolve(null);
    return api('directories', {action: 'people', like: bare, limit: 12, directory: opts.directory || '',
                               local: opts.local ? 1 : '', portal: opts.portal ? 1 : ''})
      .catch(function () { return {people: []}; }).then(function (d) {
        var items = [], seen = {};
        (d.people || []).forEach(function (p) {
          if (!p.name || seen[p.name]) return;
          seen[p.name] = 1;
          items.push({show: p.name, note: (p.local ? ((typeof i18nText === 'function' && i18nText('a local account')) || 'a local account') + (p.display ? ' · ' : '') : '')
                        + (p.display || '') + (p.mail ? ' · ' + p.mail : '')
                        + (p.disabled ? ' · switched off in the directory' : ''), data: true,
                      put: p.name, from: 0, to: input.value.length, done: true, space: false,
                      picked: opts.picked ? function () { opts.picked(p); } : null});
        });
        return items.length ? {title: opts.local ? 'Local accounts and the directory' : 'In the directory', items: items.slice(0, 20)} : null;
      });
  }, null);
}

/* ---- The time picker (1.0.53) ------------------------------------------------------
   Every list with a time window gets the same one, as in isemon: quick
   ranges, "last N minutes/hours/days/weeks", or from - to by the calendar,
   and ‹ › that move the window back and forth by its own length. It stands
   in for the <select> it replaces, under the same id: `.value` is still the
   hours (or seconds) back to its start, `.onchange` still fires, and
   `._range()` says {from, to} in seconds since 1970 (to 0 = now). */
var TP_QUICK = [
  ['m15', 'last 15 minutes', 900], ['h1', 'last hour', 3600], ['h6', 'last 6 hours', 21600],
  ['h24', 'last 24 hours', 86400], ['d3', 'last 3 days', 259200], ['d7', 'last week', 604800],
  ['d30', 'last month', 2592000], ['d90', 'last 3 months', 7776000], ['y1', 'last year', 31536000]];
var TP_CAL = [['today', 'today'], ['yesterday', 'yesterday'], ['week', 'this week'],
  ['lastweek', 'last week (Mon-Sun)'], ['month', 'this month'], ['lastmonth', 'last month (calendar)']];
function tpCalendar(k) {
  /* By the calendar, not by 86 400 s (1.0.57): a day around a change of
     summer time is 23 or 25 hours. */
  var d = new Date(); d.setHours(0, 0, 0, 0);
  var at = function (y, m, dd) { return new Date(y, m, dd).getTime() / 1000; };
  var y = d.getFullYear(), m = d.getMonth(), dd = d.getDate();
  var mon = dd - ((d.getDay() + 6) % 7);
  return {today: [at(y, m, dd), 0], yesterday: [at(y, m, dd - 1), at(y, m, dd)],
          week: [at(y, m, mon), 0], lastweek: [at(y, m, mon - 7), at(y, m, mon)],
          month: [at(y, m, 1), 0], lastmonth: [at(y, m - 1, 1), at(y, m, 1)]}[k];
}
/* The calendar window `n` steps before or after (1.0.57). */
function tpCalShift(c, n) {
  var d = new Date(); d.setHours(0, 0, 0, 0);
  var y = d.getFullYear(), m = d.getMonth(), dd = d.getDate();
  var at = function (yy, mm, x) { return Math.round(new Date(yy, mm, x).getTime() / 1000); };
  var mon = dd - ((d.getDay() + 6) % 7);
  if (c === 'today' || c === 'yesterday') {
    var base = dd + (c === 'yesterday' ? -1 : 0) + n;
    return {k: 'abs', from: at(y, m, base), to: at(y, m, base + 1)};
  }
  if (c === 'week' || c === 'lastweek') {
    var w = mon + (c === 'lastweek' ? -7 : 0) + 7 * n;
    return {k: 'abs', from: at(y, m, w), to: at(y, m, w + 7)};
  }
  var mm = m + (c === 'lastmonth' ? -1 : 0) + n;
  return {k: 'abs', from: at(y, mm, 1), to: at(y, mm + 1, 1)};
}
function tpLocal(ts) {
  var d = new Date(ts * 1000), p = function (n) { return ('0' + n).slice(-2); };
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
}
function tpWords(st) {
  if (st.k === 'all') return 'all time';
  if (st.k === 'rel') {
    var q = TP_QUICK.filter(function (x) { return x[2] === st.s; })[0];
    if (q) return q[1];
    var u = [[604800, 'weeks'], [86400, 'days'], [3600, 'hours'], [60, 'minutes']].filter(function (x) { return st.s % x[0] === 0; })[0] || [60, 'minutes'];
    return 'last ' + Math.max(1, Math.round(st.s / u[0])) + ' ' + u[1];
  }
  if (st.k === 'cal') return (TP_CAL.filter(function (x) { return x[0] === st.c; })[0] || ['', st.c])[1];
  var f = stamp(st.from).slice(0, 16), t = st.to ? stamp(st.to).slice(0, 16) : 'now';
  return f + ' → ' + t;
}
function tpRange(st) {
  var now = Date.now() / 1000;
  if (st.k === 'all') return {from: 0, to: 0};
  if (st.k === 'rel') return {from: now - st.s, to: 0};
  if (st.k === 'cal') { var c = tpCalendar(st.c); return {from: c[0], to: c[1]}; }
  return {from: st.from, to: st.to || 0};
}
function timePicker(id, opts) {
  opts = opts || {};
  var old = $(id);
  var keep = 'acme.tp.' + id;
  var st = null;
  try { st = JSON.parse(localStorage.getItem(keep) || 'null'); } catch (e) { st = null; }
  if (!st || !st.k || (st.k === 'all' && !opts.all)) st = opts.start || {k: 'rel', s: 86400};
  var wrap = el('div', 'tp');
  var prev = el('button', 'tp-step', '‹'); prev.type = 'button'; prev.title = 'The window before this one';
  var main = el('button', 'tp-main'); main.type = 'button';
  var next = el('button', 'tp-step', '›'); next.type = 'button'; next.title = 'The window after this one';
  wrap.appendChild(prev); wrap.appendChild(main); wrap.appendChild(next);
  if (old && old.title) wrap.title = old.title;
  var pop = null;
  function fire() {
    try { localStorage.setItem(keep, JSON.stringify(st)); } catch (e) { /* not kept */ }
    paint();
    if (typeof wrap.onchange === 'function' && !wrap._quiet) wrap.onchange();
  }
  function paint() {
    clear(main);
    main.appendChild(setButtonIcon(el('span', 'tp-ico'), 'clock', ''));
    main.appendChild(el('span', 'tp-words', tpWords(st)));
    var r = tpRange(st);
    next.disabled = !r.to;
    prev.disabled = st.k === 'all';
  }
  function shift(dir) {
    var r = tpRange(st), now = Date.now() / 1000;
    if (st.k === 'cal' || (st.k === 'abs' && st.c)) {
      /* By whole days, weeks, months (1.0.57) - and still by them after the
         first step (1.0.61): the window remembers what it was stepped from,
         where a fixed length of seconds drifted off the 1st of the month. */
      var c = st.c, n = (st.k === 'cal' ? 0 : (st.n || 0)) + dir;
      if (n === 0 && (c === 'today' || c === 'week' || c === 'month')) {
        st = {k: 'cal', c: c};
      } else {
        var nx = tpCalShift(c, n);
        st = {k: 'abs', from: nx.from, to: nx.to >= now ? 0 : nx.to, c: c, n: n};
      }
      fire();
      return;
    }
    var to = r.to || now, len = Math.max(60, Math.round((to - r.from) / 60) * 60);
    var nf = Math.round(r.from + dir * len), nt = Math.round(to + dir * len);
    if (nt >= now - 30) {
      /* Back to "up to now" in the shape it had: a fixed start stays fixed. */
      st = st.k === 'rel' ? {k: 'rel', s: len} : {k: 'abs', from: nf, to: 0};
    } else st = {k: 'abs', from: nf, to: nt};
    fire();
  }
  prev.onclick = function () { shift(-1); };
  next.onclick = function () { shift(1); };
  function close() {
    if (pop) {
      pop.remove(); pop = null;
      document.removeEventListener('mousedown', outside, true);
      document.removeEventListener('keydown', keys, true);
      document.removeEventListener('focusin', away, true);
      window.removeEventListener('scroll', place, true);
      window.removeEventListener('resize', place);
      clearInterval(gone);
      main.setAttribute('aria-expanded', 'false');
    }
  }
  wrap._close = close;
  function outside(e) { if (pop && !pop.contains(e.target) && !wrap.contains(e.target)) close(); }
  /* hunt w10: Escape left it open (its window stayed over the next tab too), the keyboard never
     reached it (put at the end of the page, after everything else) and it stayed where it was
     opened while the page scrolled under it - as the other pickers: Escape closes it and gives
     the focus back, it opens with the focus on the window chosen, the focus going elsewhere
     closes it, and it follows its button (closed once the button is gone from the page). */
  function keys(e) {
    if (e.key === 'Escape' && pop) { e.preventDefault(); e.stopPropagation(); close(); main.focus(); }
  }
  function away(e) { if (pop && !pop.contains(e.target) && !wrap.contains(e.target)) close(); }
  var gone = null;
  function place(e) {
    if (!pop) return;
    if (e && e.type === 'scroll' && e.target && e.target.nodeType === 1 && pop.contains(e.target)) return;
    if (!main.isConnected || !main.getClientRects().length) { close(); return; }
    var box = wrap.getBoundingClientRect();
    var w = Math.min(640, window.innerWidth - 16);
    pop.style.width = w + 'px';
    pop.style.left = Math.max(8, Math.min(box.right - w, window.innerWidth - w - 8)) + 'px';
    /* Kept inside the window (1.0.103): on a phone it was 700 px tall from
       halfway down, its lower half out of reach. Up over the box when there
       is more room above; scrolled inside itself when neither is enough. */
    var below = window.innerHeight - box.bottom - 14, above = box.top - 14;
    pop.style.maxHeight = '';
    var h = pop.offsetHeight;
    if (h > below && above > below) {
      pop.style.maxHeight = above + 'px';
      pop.style.top = Math.max(8, box.top - 6 - Math.min(h, above)) + 'px';
    } else {
      pop.style.maxHeight = Math.max(160, below) + 'px';
      pop.style.top = (box.bottom + 6) + 'px';
    }
  }
  main.setAttribute('aria-haspopup', 'dialog');
  main.setAttribute('aria-expanded', 'false');
  main.onclick = function () {
    if (pop) { close(); return; }
    pop = el('div', 'tp-pop');
    var cols = el('div', 'tp-cols');
    var quick = el('div', 'tp-col');
    quick.appendChild(el('div', 'tp-h', 'Quick'));
    var grid = el('div', 'tp-quick');
    TP_QUICK.concat(opts.all ? [['all', 'all time', 0]] : []).forEach(function (q) {
      var b = el('button', 'tp-q', q[1]); b.type = 'button';
      if ((st.k === 'rel' && st.s === q[2]) || (q[0] === 'all' && st.k === 'all')) b.classList.add('on');
      b.onclick = function () { st = q[0] === 'all' ? {k: 'all'} : {k: 'rel', s: q[2]}; close(); fire(); };
      grid.appendChild(b);
    });
    quick.appendChild(grid);
    quick.appendChild(el('div', 'tp-h', 'By the calendar'));
    var cal = el('div', 'tp-quick');
    TP_CAL.forEach(function (c) {
      var b = el('button', 'tp-q', c[1]); b.type = 'button';
      if (st.k === 'cal' && st.c === c[0]) b.classList.add('on');
      b.onclick = function () { st = {k: 'cal', c: c[0]}; close(); fire(); };
      cal.appendChild(b);
    });
    quick.appendChild(cal);
    cols.appendChild(quick);
    var own = el('div', 'tp-col');
    own.appendChild(el('div', 'tp-h', 'The last…'));
    var rel = el('div', 'tp-row');
    var n = textBox('', '', 'tp-n'); n.inputMode = 'numeric';
    var unit = selectBox([['60', 'minutes'], ['3600', 'hours'], ['86400', 'days'], ['604800', 'weeks']], '3600');
    if (st.k === 'rel') {
      var u = [604800, 86400, 3600, 60].filter(function (x) { return st.s % x === 0; })[0] || 60;
      n.value = st.s / u; unit.value = String(u);
    } else n.value = '12';
    var go1 = cmdButton('Show', 'check', 'small primary');
    go1.onclick = function () {
      var v = Math.max(1, Math.round(Number(n.value) || 0));
      st = {k: 'rel', s: v * Number(unit.value)}; close(); fire();
    };
    n.onkeydown = function (e) { if (e.key === 'Enter') go1.onclick(); };
    rel.appendChild(n); rel.appendChild(unit); rel.appendChild(go1);
    own.appendChild(rel);
    own.appendChild(el('div', 'tp-h', 'From - to'));
    var r0 = tpRange(st), now = Date.now() / 1000;
    var f = el('input', 'tp-dt'); f.type = 'datetime-local'; f.value = tpLocal(r0.from || now - 86400);
    var t = el('input', 'tp-dt'); t.type = 'datetime-local'; t.value = r0.to ? tpLocal(r0.to) : '';
    var fr = el('label', 'tp-lab'); fr.appendChild(el('span', '', 'From')); fr.appendChild(f);
    var tr = el('label', 'tp-lab'); tr.appendChild(el('span', '', 'Until')); tr.appendChild(t);
    own.appendChild(fr); own.appendChild(tr);
    own.appendChild(el('div', 'tp-s', 'An empty end means up to now.'));
    var go2 = cmdButton('Show this window', 'check', 'small primary');
    go2.onclick = function () {
      var a = f.value ? new Date(f.value).getTime() / 1000 : 0;
      var b = t.value ? new Date(t.value).getTime() / 1000 : 0;
      if (!a) { toast('give the start', 'bad'); return; }
      if (b && b <= a) { toast('the end is before the start', 'bad'); return; }
      st = b ? {k: 'abs', from: Math.round(a), to: Math.round(b)} : {k: 'rel', s: Math.max(60, Math.round(Date.now() / 1000 - a))};
      if (!b) st = {k: 'abs', from: Math.round(a), to: 0};
      close(); fire();
    };
    own.appendChild(go2);
    cols.appendChild(own);
    pop.appendChild(cols);
    document.body.appendChild(pop);
    place();
    pop.style.overflow = 'auto';
    main.setAttribute('aria-expanded', 'true');
    setTimeout(function () { if (pop) document.addEventListener('mousedown', outside, true); }, 0);
    document.addEventListener('keydown', keys, true);
    document.addEventListener('focusin', away, true);
    window.addEventListener('scroll', place, true);
    window.addEventListener('resize', place);
    gone = setInterval(function () { if (!main.isConnected || !main.getClientRects().length) close(); }, 400);
    var first = pop.querySelector('.tp-q.on') || pop.querySelector('.tp-q');
    if (first) { try { first.focus({preventScroll: true}); } catch (e) { first.focus(); } }
  };
  wrap._range = function () { var r = tpRange(st); return {from: Math.floor(r.from), to: Math.ceil(r.to), words: tpWords(st)}; };
  wrap._set = function (s) { st = s; fire(); };
  /* the window this picker starts with on its page (1.0.79): Clear puts that one back */
  wrap._start = opts.start || {k: 'rel', s: 86400};
  Object.defineProperty(wrap, 'value', {get: function () {
    var r = tpRange(st);
    if (st.k === 'all') return '0';
    var back = Date.now() / 1000 - r.from;
    return String(opts.unit === 's' ? Math.ceil(back) : Math.max(1, Math.ceil(back / 3600)));
  }});
  wrap.id = id;
  if (old) { wrap.className += ' ' + (old.className || ''); old.parentNode.replaceChild(wrap, old); }
  paint();
  return wrap;
}
/* The query part for the API: `from` and `to`, and `hours` back to the start
   for the endpoints that still want it. */
function tpQuery(id, fromName, toName) {
  var p = $(id);
  if (!p || !p._range) return '';
  var r = p._range();
  return (r.from ? '&' + (fromName || 'from') + '=' + r.from : '') + (r.to ? '&' + (toName || 'to') + '=' + r.to : '');
}

/* ---- drawn again by itself, under somebody working (1.0.123) -------------
   A part of a page that refreshes itself is drawn into a box of its own first
   and put in by `liveFill`. When nobody is working in it, it simply replaces
   what was there. When somebody is - a list open, a box being typed in, a
   switch just turned, the mouse held down - the card they are in stays as it
   is, the very same elements, never taken out of the page (a list taken out
   closes), and everything around it is drawn new. A card whose shape has
   changed under them waits, and is drawn the moment they leave it. What was
   changed in a card that is not being worked in any more but was not saved
   yet goes over into the new card. */
var LIVE_PRESS = null;
document.addEventListener('pointerdown', function (e) { LIVE_PRESS = e.target; }, true);
document.addEventListener('pointerup', function () { setTimeout(function () { LIVE_PRESS = null; liveOwed(); }, 0); }, true);
document.addEventListener('pointercancel', function () { LIVE_PRESS = null; }, true);
document.addEventListener('focusout', function () { setTimeout(liveOwed, 0); }, true);
document.addEventListener('keydown', function (e) { if (e.key === 'Escape' || e.key === 'Enter' || e.key === 'Tab') setTimeout(liveOwed, 0); }, true);

function liveControl(node) {
  if (!node || node === document.body || !node.tagName) return false;
  if (node.isContentEditable) return true;
  if (node.tagName === 'SELECT' || node.tagName === 'TEXTAREA') return true;
  if (node.tagName === 'INPUT') return !/^(button|submit|reset|image)$/i.test(node.type || '');
  return false;
}
/** The card in `host` somebody is working in now, or null. */
function liveWorkedIn(host) {
  if (!host) return null;
  var on = document.activeElement;
  var at = null;
  if (liveControl(on) && host.contains(on)) at = on;
  else if (LIVE_PRESS && LIVE_PRESS.isConnected && host.contains(LIVE_PRESS)) at = LIVE_PRESS;
  else if (Date.now() - SELECTED_AT < 15000 && liveSelectedIn(host)) at = liveSelectedIn(host);
  else if (typeof SETHELP !== 'undefined' && SETHELP && SETHELP.style.display === 'block' && SETHELP._over
           && SETHELP._over.isConnected && host.contains(SETHELP._over)) at = SETHELP._over;
  if (!at) return null;
  var unit = at.closest ? at.closest('.card, .modal-box, tr, .set-item') : null;
  if (unit && (unit === host || !host.contains(unit))) unit = null;
  if (!unit) {
    unit = at;
    while (unit.parentNode && unit.parentNode !== host) unit = unit.parentNode;
  }
  return unit;
}
function liveSelectedIn(host) {
  try {
    var sel = window.getSelection ? window.getSelection() : null;
    if (sel && !sel.isCollapsed && sel.anchorNode && host.contains(sel.anchorNode)) {
      return sel.anchorNode.nodeType === 1 ? sel.anchorNode : sel.anchorNode.parentNode;
    }
  } catch (e) { /* nothing selected */ }
  return null;
}
function livePath(host, node) {
  var path = [];
  while (node && node !== host) {
    var p = node.parentNode;
    if (!p) return null;
    path.unshift(Array.prototype.indexOf.call(p.childNodes, node));
    node = p;
  }
  return node === host ? path : null;
}
function liveAt(root, path) {
  var n = root;
  for (var i = 0; i < path.length; i++) {
    n = n && n.childNodes[path[i]];
    if (!n) return null;
  }
  return n;
}
function liveControls(root) {
  return root && root.querySelectorAll ? Array.prototype.slice.call(root.querySelectorAll('input, select, textarea')) : [];
}
function liveChanged(c) {
  if (c.tagName === 'SELECT') {
    return Array.prototype.some.call(c.options, function (o) { return o.selected !== o.defaultSelected; });
  }
  if (c.type === 'checkbox' || c.type === 'radio') return c.checked !== c.defaultChecked;
  if (c.type === 'file') return false;
  return c.value !== c.defaultValue;
}
/* What was changed and not saved, over into the new elements at the same
   place - by the controls' order, and only when the two have the same ones. */
function liveCarry(oldRoot, newRoot) {
  /* A fold opened stays open, one shut stays shut. */
  if (oldRoot && oldRoot.querySelectorAll && newRoot && newRoot.querySelectorAll) {
    var da = oldRoot.tagName === 'DETAILS' ? [oldRoot] : Array.prototype.slice.call(oldRoot.querySelectorAll('details'));
    var db = newRoot.tagName === 'DETAILS' ? [newRoot] : Array.prototype.slice.call(newRoot.querySelectorAll('details'));
    if (da.length && da.length === db.length) da.forEach(function (x, i) { if (db[i].open !== x.open) db[i].open = x.open; });
  }
  var a = liveControls(oldRoot), b = liveControls(newRoot);
  if (!a.length || a.length !== b.length) return;
  for (var i = 0; i < a.length; i++) {
    if (a[i].tagName !== b[i].tagName || (a[i].type || '') !== (b[i].type || '')) return;
  }
  a.forEach(function (c, i) {
    if (!liveChanged(c)) return;
    var n = b[i];
    if (c.type === 'checkbox' || c.type === 'radio') {
      if (n.checked === c.checked) return;
      n.checked = c.checked;
    } else {
      if (n.value === c.value) return;
      n.value = c.value;
      if (n.value !== c.value) return;          // a choice the new list does not have
    }
    /* No events: a change can be an action (a switch that saves at once),
       and a form that keeps a draft has drawn the same value anyway. */
  });
}
/* `fresh`'s children into `host`, keeping `keep` (found at `path`) as it is. */
function liveMerge(host, fresh, path, depth) {
  var k = path[depth];
  var kept = host.childNodes[k];
  var mine = fresh.childNodes[k];
  var before = Array.prototype.slice.call(fresh.childNodes, 0, k);
  var after = Array.prototype.slice.call(fresh.childNodes, k + 1);
  Array.prototype.slice.call(host.childNodes).forEach(function (c, i) {
    if (c === kept) return;
    var twin = i < k ? before[i] : after[i - k - 1];
    if (twin) liveCarry(c, twin);
    host.removeChild(c);
  });
  before.forEach(function (c) { host.insertBefore(c, kept); });
  after.forEach(function (c) { host.appendChild(c); });
  if (depth + 1 < path.length) {
    if (mine.nodeType === 1 && kept.nodeType === 1 && mine.className !== kept.className) kept.className = mine.className;
    liveMerge(kept, mine, path, depth + 1);
  }
}
/* The scrolled boxes around `host` (and the page), with where each was. */
/* 1.0.300: the scrolled boxes INSIDE `host` (a list's own scrolled table), where each was -
   a redraw puts new ones in their place, which began at the top: after a switch, an edit
   closed, a refresh, the list jumped to its start. Found again by their place and kind. */
function liveScrolls(host) {
  var out = [];
  if (!host || !host.querySelectorAll) return out;
  Array.prototype.forEach.call(host.querySelectorAll('*'), function (n) {
    var t = VIEW_ST ? VIEW_ST.get.call(n) : n.scrollTop, l = n.scrollLeft;
    if (t < 1 && l < 1) return;
    var path = [], c = n;
    while (c && c !== host) {
      path.unshift(Array.prototype.indexOf.call(c.parentNode.children, c));
      c = c.parentNode;
    }
    if (c === host) out.push({path: path, tag: n.tagName, cls: String(n.className || ''), top: t, left: l});
  });
  return out;
}
function liveScrollsBack(host, held) {
  (held || []).forEach(function (h) {
    var n = host;
    for (var i = 0; n && i < h.path.length; i++) n = n.children[h.path[i]];
    if (!n || n.tagName !== h.tag || String(n.className || '') !== h.cls) return;
    if (h.top >= 1) {
      if (VIEW_ST) VIEW_ST.set.call(n, h.top); else n.scrollTop = h.top;
      if (VIEWKEEP.tops) VIEWKEEP.tops.set(n, n.scrollTop);
    }
    if (h.left >= 1) n.scrollLeft = h.left;
  });
}
function scrollHeld(host) {
  var out = [];
  for (var n = host.parentNode; n && n.nodeType === 1; n = n.parentNode) {
    if (n.scrollTop > 0 && n.scrollHeight > n.clientHeight) out.push([n, n.scrollTop]);
  }
  var se = document.scrollingElement || document.documentElement;
  if (se && se.scrollTop > 0) out.push([se, se.scrollTop]);
  return out;
}
function scrollBack(held) {
  held.forEach(function (h) { if (h[0].scrollTop !== h[1]) h[0].scrollTop = h[1]; });
}
var LIVE_OWED = [];
function liveOwed() {
  if (!LIVE_OWED.length) return;
  var owed = LIVE_OWED;
  LIVE_OWED = [];
  owed.forEach(function (o) {
    if (o.host.isConnected && o.host._liveGen === o.gen) liveFill(o.host, o.build, true, o.after);
  });
}
/** `build(box)` draws into an empty box; what it drew goes into `host`.
    `live`: drawn by a refresh, not by something the person did - only then
    is a card being worked in kept. `after()` runs once it is in. */
var LIVE_DRAW = false;
/** Draws whatever `fn` draws as a refresh - not something the person did. */
function liveRun(fn) {
  var was = LIVE_DRAW;
  LIVE_DRAW = true;
  try { return fn(); } finally { LIVE_DRAW = was; }
}
function liveFill(host, build, live, after) {
  if (!host) return;
  if (live === undefined) live = LIVE_DRAW;
  host._liveGen = (host._liveGen || 0) + 1;
  var box = document.createElement(host.tagName === 'TBODY' ? 'tbody' : 'div');
  build(box);
  var keep = live ? liveWorkedIn(host) : null;
  if (!keep) {
    if (live) {
      var old = Array.prototype.slice.call(host.childNodes);
      var neu = Array.prototype.slice.call(box.childNodes);
      if (old.length === neu.length) old.forEach(function (c, i) { liveCarry(c, neu[i]); });
    }
    /* Where the page was scrolled to is kept by the page itself (1.0.105, viewKeep): the
       scroll put back here after the swap came too late - the browser had already cut it
       to the shorter page, and a switch near the end still pulled the page up. */
    var inner = liveScrolls(host);
    clear(host);
    while (box.firstChild) host.appendChild(box.firstChild);
    liveScrollsBack(host, inner);
  } else {
    var path = livePath(host, keep);
    var twin = path && liveAt(box, path);
    if (!twin || twin.nodeType !== 1 || twin.tagName !== keep.tagName || (twin.id || '') !== (keep.id || '')) {
      /* Its shape changed: drawn once they leave it. */
      LIVE_OWED = LIVE_OWED.filter(function (o) { return o.host !== host; });
      LIVE_OWED.push({host: host, build: build, gen: host._liveGen, after: after});
      return;
    }
    liveMerge(host, box, path, 0);
  }
  if (after) after();
}

/* ---- the second step of signing in to the administration (1.0.125) -------
   On the sign-in page, after a right password: the code of the way the
   account set up - or, the first time, choosing a way and setting it up. */
function mfaStep() {
  var box = $('mfa-box');
  if (!box) return;
  box.hidden = false;
  /* The second step is no choice (1.0.100): the other ways' buttons are not on its screen. */
  ['krb-box', 'cert-box', 'cert-pw'].forEach(function (id) { var x = $(id); if (x) (id === 'cert-pw' ? x.parentNode : x).hidden = true; });
  /* Room for it (1.0.126): the picture and the welcome line go while the
     second step is asked. */
  document.body.classList.add('mfa-on');
  clear(box);
  box.appendChild(el('p', 'muted', 'Checking…'));
  api('mfa').then(function (d) { mfaDraw(box, d); }).catch(function (e) {
    clear(box);
    box.appendChild(el('p', 'said bad', String(e.message || e)));
    box.appendChild(mfaOut());
  });
}
var MFA_WORDS = {app: 'App', mail: 'E-mail', sms: 'SMS', passkey: 'Face ID / Touch ID'};
/* A passkey as the second step (1.0.51): the device's face, finger or PIN after the password -
   WebAuthn, binary as base64url both ways. Only on the pages opened by their name over HTTPS. */
function pkBytes(s) {
  s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  var bin = atob(s), out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
function pkText(buf) {
  var b = new Uint8Array(buf), bin = '';
  for (var i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function pkCan() {
  return !!(window.PublicKeyCredential && navigator.credentials && location.protocol === 'https:'
    && !/^[0-9.]+$|^\[/.test(location.hostname));
}
function pkDevice() {
  var ua = navigator.userAgent || '';
  if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'iPad';
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/Mac/.test(ua)) return 'Mac';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Android/.test(ua)) return 'Android';
  return 'this device';
}
function pkCantSay(box) {
  box.appendChild(el('p', 'said bad', 'A passkey works on the pages opened by their name over HTTPS (https://name/), with a certificate this browser trusts - not by an address.'));
}
/* Cancelled by the person: nothing said; "has one already": said so. */
function pkFailed(said, e) {
  if (e && e.name === 'AbortError') { said.className = 'said'; said.textContent = ''; return; }
  if (e && e.name === 'NotAllowedError') { said.className = 'said'; said.textContent = 'Cancelled or timed out - try again.'; return; }
  said.className = 'said bad';
  said.textContent = e && e.name === 'InvalidStateError' ? 'This device has a passkey of this account already.' : String((e && e.message) || e);
}
function pkCheckForm(box, d) {
  if (!pkCan()) { pkCantSay(box); return; }
  var go = cmdButton('Use Face ID / Touch ID', 'key', 'primary');
  go.type = 'button';
  var said = el('div', 'said');
  /* The question asked when the form is drawn (1.0.52): the tap then calls Face ID at once - a
     fetch between them used up Safari's allowance on a slow line. */
  var ready = null;
  var ask = function () {
    return api('mfa', {action: 'pk_begin'}).then(function (r) {
      var o = r.publicKey;
      o.challenge = pkBytes(o.challenge);
      o.allowCredentials = (o.allowCredentials || []).map(function (c) { return {type: c.type, id: pkBytes(c.id)}; });
      return o;
    });
  };
  /* kept 4 minutes at most (the server's question lasts 5), one asking at a time (1.0.52) */
  var readyAt = 0, pending = null;
  var prepare = function () {
    pending = ask().then(function (o) { ready = o; readyAt = Date.now(); return o; })
      .catch(function (e) { said.className = 'said bad'; said.textContent = String(e.message || e); return null; })
      .then(function (o) { pending = null; return o; });
  };
  prepare();
  go.onclick = function () {
    go.disabled = true;
    said.className = 'said';
    said.textContent = '';
    var o = (ready && Date.now() - readyAt < 240000) ? ready : null;
    ready = null;
    var later = function () {
      return (pending || Promise.resolve(null)).then(function (x) { return x && Date.now() - readyAt < 240000 ? x : ask(); })
        .then(function (x) { ready = null; return navigator.credentials.get({publicKey: x}); });
    };
    (o ? navigator.credentials.get({publicKey: o}) : later()).then(function (cr) {
      return api('mfa', {action: 'check', id: cr.id, clientDataJSON: pkText(cr.response.clientDataJSON),
        authenticatorData: pkText(cr.response.authenticatorData), signature: pkText(cr.response.signature)});
    }).then(function (r) {
      said.className = 'said good';
      said.textContent = r.message || 'Welcome back.';
      setTimeout(function () { location.reload(); }, 400);
    }).catch(function (e) { go.disabled = false; pkFailed(said, e); prepare(); });
  };
  box.appendChild(go);
  box.appendChild(said);
  setTimeout(function () { go.focus(); }, 30);
}
function pkEnrolForm(body, d) {
  body.appendChild(el('p', 'small muted', 'This device asks for your face, your finger or its PIN, and keeps a passkey for these pages (on an iPad or iPhone in the iCloud Keychain, so your other Apple devices have it too). The server keeps only its public part. It works on this name only: ' + location.hostname + '.'));
  if (!pkCan()) { pkCantSay(body); return; }
  var go = cmdButton('Set it up with this device', 'key', 'primary');
  go.type = 'button';
  var said = el('div', 'said');
  var ready = null;      /* asked ahead, so the tap calls the device at once (1.0.52) */
  var ask = function () {
    return api('mfa', {action: 'enrol_start', kind: 'passkey'}).then(function (r) {
      var o = r.publicKey;
      o.challenge = pkBytes(o.challenge);
      o.user.id = pkBytes(o.user.id);
      o.excludeCredentials = (o.excludeCredentials || []).map(function (c) { return {type: c.type, id: pkBytes(c.id)}; });
      return o;
    });
  };
  /* kept 4 minutes at most (the server's question lasts 5), one asking at a time (1.0.52) */
  var readyAt = 0, pending = null;
  var prepare = function () {
    pending = ask().then(function (o) { ready = o; readyAt = Date.now(); return o; })
      .catch(function (e) { said.className = 'said bad'; said.textContent = String(e.message || e); return null; })
      .then(function (o) { pending = null; return o; });
  };
  prepare();
  go.onclick = function () {
    go.disabled = true;
    said.className = 'said';
    said.textContent = '';
    var o = (ready && Date.now() - readyAt < 240000) ? ready : null;
    ready = null;
    var later = function () {
      return (pending || Promise.resolve(null)).then(function (x) { return x && Date.now() - readyAt < 240000 ? x : ask(); })
        .then(function (x) { ready = null; return navigator.credentials.create({publicKey: x}); });
    };
    (o ? navigator.credentials.create({publicKey: o}) : later()).then(function (cr) {
      return api('mfa', {action: 'enrol_confirm', kind: 'passkey', name: pkDevice() + ' · ' + new Date().toLocaleDateString(),
        clientDataJSON: pkText(cr.response.clientDataJSON), attestationObject: pkText(cr.response.attestationObject)});
    }).then(function (r) {
      said.className = 'said good';
      said.textContent = r.message || 'Done.';
      setTimeout(function () { location.reload(); }, 400);
    }).catch(function (e) { go.disabled = false; pkFailed(said, e); prepare(); });
  };
  body.appendChild(go);
  body.appendChild(said);
}
function mfaOut() {
  var b = cmdButton('Sign out', 'out', 'ghost');
  b.type = 'button';
  b.onclick = function () { api('logout', {}).then(function () { location.reload(); }, function () { location.reload(); }); };
  return b;
}
function mfaCodeForm(box, d, action, words, after) {
  var f = el('form', 'mfa-form');
  var row = el('div', 'mfa-row');
  var code = textBox('', '123456', 'mono mfa-code');
  code.inputMode = 'numeric';
  code.autocomplete = 'one-time-code';
  code.maxLength = 32;      /* "12345 67890" fits (otp 1.0.227): 10 cut a 10-digit code short */
  row.appendChild(code);
  var go = cmdButton(words, 'check', 'primary');
  go.type = 'submit';
  row.appendChild(go);
  f.appendChild(row);
  var said = el('div', 'said');
  f.appendChild(said);
  f.addEventListener('submit', function (e) {
    e.preventDefault();
    if (!code.value.trim()) { code.focus(); return; }
    go.disabled = true;
    said.className = 'said';
    said.textContent = '';
    api('mfa', {action: action, code: code.value}).then(function (r) {
      said.className = 'said good';
      said.textContent = r.message || 'Welcome back.';
      setTimeout(function () { location.reload(); }, 400);
    }).catch(function (e) {
      go.disabled = false;
      said.className = 'said bad';
      said.textContent = String(e.message || e);
      code.value = '';
      code.focus();
    });
  });
  box.appendChild(f);
  setTimeout(function () { code.focus(); }, 30);
  if (after) after(f);
  return f;
}
function mfaDraw(box, d) {
  clear(box);
  var head = el('div', 'mfa-head');
  head.appendChild(el('b', '', d.stage === 'enrol' ? 'Set up the second step' : 'The second step'));
  head.appendChild(noI18n(el('span', 'muted small mono', ' ' + (d.name || ''))));
  box.appendChild(head);
  if (d.stage === 'check') {
    if (d.kind === 'passkey') {
      box.appendChild(el('p', 'lede', 'Your face, your finger or the PIN of the device that keeps the passkey of these pages.'));
      pkCheckForm(box, d);
    } else if (d.kind === 'app') {
      box.appendChild(el('p', 'lede', 'The code your authenticator app shows for these pages now.'));
      mfaCodeForm(box, d, 'check', 'Sign in');
    } else {
      var p = el('p', 'lede', d.kind === 'mail' ? 'A code is sent by e-mail to ' + d.dest + '.' : 'A code is sent by SMS to ' + d.dest + '.');
      box.appendChild(p);
      var send = cmdButton('Send the code', 'mail', 'primary');
      send.type = 'button';
      var sent = el('div', 'said');
      var form = null;
      send.onclick = function () {
        send.disabled = true;
        sent.className = 'said';
        sent.textContent = 'Sending…';
        api('mfa', {action: 'send'}).then(function (r) {
          sent.className = 'said good';
          sent.textContent = 'Sent to ' + r.sent_to + ' - write the code from it below.';
          setButtonIcon(send, 'mail', 'Send another');
          send.classList.remove('primary');
          setTimeout(function () { send.disabled = false; }, 30000);
          if (!form) form = mfaCodeForm(box, d, 'check', 'Sign in');
          else form.querySelector('input').focus();
        }).catch(function (e) { send.disabled = false; sent.className = 'said bad'; sent.textContent = String(e.message || e); });
      };
      box.appendChild(send);
      box.appendChild(sent);
    }
  } else {
    box.appendChild(el('p', 'lede small', 'After the password these pages ask for a code too - choose how.'));
    var seg = el('div', 'seg mfa-ways');
    var body = el('div', 'mfa-body');
    (d.methods || ['app']).forEach(function (k, i) {
      var b = el('button', 'mfa-way', MFA_WORDS[k] || k);
      b.type = 'button';
      b.onclick = function () {
        Array.prototype.forEach.call(seg.children, function (x) { x.classList.toggle('on', x === b); });
        mfaWay(body, d, k);
      };
      seg.appendChild(b);
      if (i === 0) setTimeout(function () { b.click(); }, 0);
    });
    box.appendChild(seg);
    box.appendChild(body);
  }
  var foot = el('div', 'mfa-foot');
  foot.appendChild(mfaOut());
  box.appendChild(foot);
}
function mfaWay(body, d, kind) {
  clear(body);
  if (kind === 'passkey') { pkEnrolForm(body, d); return; }
  if (kind === 'app') {
    body.appendChild(el('p', 'small muted', 'Scan it with the app (Google or Microsoft Authenticator…) and write the six digits it shows.'));
    var pic = el('div', 'mfa-qr');
    pic.appendChild(el('span', 'muted small', 'Making it…'));
    body.appendChild(pic);
    api('mfa', {action: 'enrol_start', kind: 'app'}).then(function (r) {
      clear(pic);
      var img = el('img');
      img.src = r.qr;
      img.alt = 'QR code';
      pic.appendChild(img);
      var key = noI18n(el('div', 'mono small mfa-key', r.secret));
      key.title = 'Typed into the app instead of scanning';
      pic.appendChild(key);
      mfaCodeForm(body, d, 'enrol_confirm', 'Sign in');
    }).catch(function (e) { clear(pic); pic.appendChild(el('p', 'said bad', String(e.message || e))); });
    return;
  }
  body.appendChild(el('p', 'small muted', kind === 'mail' ? 'The address the codes go to - a code goes there now to prove it is yours.'
    : 'The phone number with its country code - a code goes there now to prove it is yours.'));
  var drow = el('div', 'mfa-row');
  var dest = textBox('', kind === 'mail' ? 'novak@example.cz' : '+420 603 123 456', 'mono');
  drow.appendChild(dest);
  var send = cmdButton('Send a code', kind === 'mail' ? 'mail' : 'phone', '');
  send.type = 'button';
  drow.appendChild(send);
  var sent = el('div', 'said');
  var form = null;
  send.onclick = function () {
    if (!dest.value.trim()) { dest.focus(); return; }
    send.disabled = true;
    sent.className = 'said';
    sent.textContent = 'Sending…';
    api('mfa', {action: 'enrol_start', kind: kind, dest: dest.value}).then(function (r) {
      sent.className = 'said good';
      sent.textContent = 'Sent to ' + r.sent_to + ' - write the code from it below.';
      setButtonIcon(send, kind === 'mail' ? 'mail' : 'phone', 'Send another');
      setTimeout(function () { send.disabled = false; }, 30000);
      if (!form) form = mfaCodeForm(body, d, 'enrol_confirm', 'Sign in');
      else form.querySelector('input').focus();
    }).catch(function (e) { send.disabled = false; sent.className = 'said bad'; sent.textContent = String(e.message || e); });
  };
  dest.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); send.click(); } });
  body.appendChild(drow);
  body.appendChild(sent);
}

/* ---- signing in with Windows - Kerberos (1.0.99, as otp 1.0.274) ------------------------------
   fetch() of the same origin: the browser answers the page's 401 "WWW-Authenticate: Negotiate"
   by itself when this name is among its intranet sites - no code here ever sees the ticket. Not
   api(): its 401 means "signed out". The administration and the portal alike: the box
   (#krb-box) says the part (data-part), whether to try at once (data-auto) and whether a
   password is offered at all (data-only). Tried by itself once a tab, never after Sign out
   there (otherwise signing out would sign you straight back in).
   Both ways tried by themselves (1.0.100): Windows first - this request asks the person nothing -
   and the certificate (next(), certDoor's: a visible trip to its port, the chooser, the PIN) only
   when this computer has no ticket at all. A refusal by Windows (a ticket, but not let in) stops
   there and says why: it is no reason to try the other way. Windows not tried by itself: next()
   at once. */
function krbAsk(what) {
  return fetch('?api=' + what, {method: 'POST', credentials: 'same-origin',
    headers: {'Content-Type': 'application/json'}, body: '{}'})
    .then(function (r) {
      return r.text().then(function (t) {
        var d = {};
        try { d = JSON.parse(t) || {}; } catch (e) { d = {error: r.status === 404 ? 'signing in with Windows is switched off here' : 'refused'}; }
        return {ok: r.ok, status: r.status, d: d};
      });
    }, function () { return {ok: false, status: 0, d: {error: 'the server could not be reached'}}; });
}
function krbFlag(part, which, on) {
  var k = 'acme.krb.' + which + '.' + part;
  try {
    if (on === undefined) return !!sessionStorage.getItem(k);
    if (on) sessionStorage.setItem(k, '1'); else sessionStorage.removeItem(k);
  } catch (e) { }
  return false;
}
/* Signed out on purpose: never by itself again in this tab. */
function krbSignedOut(part) { krbFlag(part, 'out', true); }
/* No ticket in this browser (1.0.100): a try by itself that ended with no Kerberos ticket at all -
   the browser sent nothing (or its own Sign in dialog was cancelled), or NTLM / a password typed
   into that dialog - is remembered in this browser (localStorage, per part, when) for 30 days:
   Windows is then not tried by itself any more - on a computer outside the domain the browser's
   dialog would pop up on every visit. The button stays; a Windows sign-in clears it. A refusal
   of a real ticket is never remembered (it is said, per tab). */
var KRB_NO_TICKET_MS = 30 * 86400000;
function krbNoTicket(part, now, set) {
  var k = 'acme.krb.noticket.' + part;
  try {
    if (set === true) { localStorage.setItem(k, String(now)); return true; }
    if (set === false) { localStorage.removeItem(k); return false; }
    var at = Number(localStorage.getItem(k) || 0);
    return !!at && now - at >= 0 && now - at < KRB_NO_TICKET_MS;
  } catch (e) { return false; }
}
function krbDoor(done, next) {
  next = next || function () { return false; };
  var box = $('krb-box');
  if (!box) { next(); return; }
  var part = box.dataset.part || 'admin', go = $('krb-go'), said = $('krb-said');
  var words = go.querySelector('span');
  var tryIt = function (auto) {
    go.disabled = true;
    said.className = 'said';
    said.textContent = auto ? '' : 'Asking Windows…';
    words.textContent = 'Signing in…';
    krbFlag(part, 'tried', true);
    krbAsk('kerberos-login').then(function (x) {
      go.disabled = false;
      words.textContent = 'Sign in with Windows';
      if (!x.ok) {
        var why = String(x.d.error || 'refused');
        /* No ticket at all (a computer outside the domain): on to the certificate, when that
           goes by itself too. A refusal is said, and nothing else starts. */
        if (auto && x.d.code === 'no_ticket') krbNoTicket(part, Date.now(), true);
        if (auto && x.d.code === 'no_ticket' && next()) { said.textContent = ''; return; }
        /* Tried by itself on a computer outside the domain: nothing said - the form is there. */
        if (auto && x.d.code === 'no_ticket' && box.dataset.only !== '1') { said.textContent = ''; return; }
        said.className = 'said bad';
        said.textContent = why;
        return;
      }
      krbFlag(part, 'out', false);
      krbNoTicket(part, Date.now(), false);
      done(x.d);
    });
  };
  go.onclick = function () { tryIt(false); };
  var remembered = krbNoTicket(part, Date.now());
  if (box.dataset.auto === '1' && !krbFlag(part, 'tried') && !krbFlag(part, 'out') && !remembered) tryIt(true);
  else {
    /* Windows the only way, and no ticket in this browser lately: the button, and why it was
       not tried by itself (the browser's own dialog is not sprung again). */
    if (remembered && box.dataset.auto === '1' && box.dataset.only === '1') {
      said.className = 'said';
      said.textContent = 'this browser had no Windows ticket - press the button to try again';
    }
    next();
  }
}

/* ---- signing in with a certificate - a smart card, a YubiKey (1.0.100, as otp 1.0.275) ------
   "Sign in with a certificate": a nonce first (POST ?api=cert-nonce, this page's own), then the
   certificate's own port as a top-level navigation - the browser's chooser, the card's PIN. The
   answer comes back here on 443: signed in (the second step next, as after a password), or
   ?certsaid=<kind> - a kind only, said in this page's words, never words of the address's. */
var CERT_SAID = {
  certificate: 'Certificate sign-in refused: certificate not accepted',
  revoked: 'Certificate sign-in refused: revoked',
  expired: 'Certificate sign-in refused: run out',
  allowed: 'Certificate sign-in refused: not allowed',
  unavailable: 'Certificate sign-in refused: not available just now',
  nonce: 'Certificate sign-in refused: not started from this sign-in page - try again',
  wait: 'Certificate sign-in refused: too many tries - wait a while',
  off: 'signing in with a certificate is switched off here',
  signin: 'sign in to these pages first, then try your certificate'
  /* (1.0.113's "removed" is no word of the address any more: the card's sign-outs are said by a
     word of the tab's own - cardSaidOnSignIn) */
};
function certSaid() {
  var said = '';
  try {
    var q = new URLSearchParams(location.search);
    said = q.get('certsaid') || '';
    if (said) {
      q.delete('certsaid');
      var rest = q.toString();
      history.replaceState(null, '', location.pathname + (rest ? '?' + rest : '') + location.hash);
    }
  } catch (e) { said = ''; }
  return said && CERT_SAID.hasOwnProperty(said) ? CERT_SAID[said] : (said ? CERT_SAID.certificate : '');
}
function certGo(what, body, btn, said) {
  if (btn) btn.disabled = true;
  return fetch('?api=' + what, {method: 'POST', credentials: 'same-origin',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body || {})})
    .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) { return {ok: r.ok, d: d}; }); },
          function () { return {ok: false, d: {error: 'the server could not be reached'}}; })
    .then(function (x) {
      if (x.ok && x.d && /^https:\/\//.test(String(x.d.url || ''))) return x.d.url;
      if (btn) btn.disabled = false;
      if (said) { said.className = 'said bad'; said.textContent = String((x.d && x.d.error) || 'refused'); }
      return '';
    });
}
/* Gone to by itself when the page opens (1.0.100, data-auto) - never in a loop: not after a
   refusal or a certificate not chosen (back here with ?certsaid), not after Sign out in this tab,
   not with ?nocert ("Use a password instead"), and in any case at most once in ten minutes and
   three times in a tab (a sign-in that never sticks, a browser's own error page and Back). */
var CERT_AUTO_GAP = 600000, CERT_AUTO_MOST = 3;
function certAutoRead(part) {
  var got = null;
  try { got = JSON.parse(sessionStorage.getItem('acme.cert.auto.' + part) || 'null'); } catch (e) { got = null; }
  if (!got || typeof got !== 'object') got = {};
  return {at: Array.isArray(got.at) ? got.at.filter(function (t) { return typeof t === 'number'; }) : [], no: !!got.no};
}
function certAutoWrite(part, st) {
  try { sessionStorage.setItem('acme.cert.auto.' + part, JSON.stringify({at: st.at.slice(-CERT_AUTO_MOST), no: !!st.no})); } catch (e) { }
}
/* Not by itself again in this tab: refused, not chosen, a password wanted. */
function certAutoNo(part) { var st = certAutoRead(part); st.no = true; certAutoWrite(part, st); }
function certAutoMay(part, auto, said, search, now) {
  if (!auto || said) return false;
  if (/(^|[?&])nocert([=&]|$)/.test(search || '')) return false;
  if (krbFlag(part, 'out')) return false;
  var st = certAutoRead(part);
  if (st.no || st.at.length >= CERT_AUTO_MOST) return false;
  return !st.at.some(function (t) { return now - t >= 0 && now - t < CERT_AUTO_GAP; });
}
/* The button (and the words of a refusal, back here); its answer is the page's next step after
   Windows: a function - true when it went to the certificate by itself (the page is leaving). */
function certDoor() {
  var words = certSaid(), box = $('cert-box');
  var said = box ? $('cert-said') : $('in-said');
  if (words && said) { said.className = 'said bad'; said.textContent = words; }
  /* Signed out for the card (1.0.114): why, from this tab's own word - never the address. */
  var cardWords = typeof cardSaidOnSignIn !== 'function' ? '' : cardSaidOnSignIn(box ? (box.dataset.part || 'admin') : (/\/admin\//.test(location.pathname) ? 'admin' : 'portal'));
  if (cardWords && said && !words) { said.className = 'said bad'; said.textContent = cardWords; }
  if (!box) return function () { return false; };
  var part = box.dataset.part || 'admin', go = $('cert-go'), pw = $('cert-pw'), wait = null;
  /* nothing serves the certificate's port just now (hunt M round 3): the note, never the page
     sent to a port nobody answers on - and nothing gone to by itself */
  if (box.dataset.ready === '0') { go.disabled = true; return function () { return false; }; }
  if (words || /(^|[?&])nocert([=&]|$)/.test(location.search)) certAutoNo(part);
  var leave = function () {
    said.className = 'said';
    said.textContent = '';
    certGo('cert-nonce', {}, go, said).then(function (url) { if (url) location.href = url; });
  };
  go.onclick = function () { if (wait) { clearTimeout(wait); wait = null; } leave(); };
  if (pw) pw.onclick = function (e) {
    /* This tab stays with the password: nothing gone to by itself, the address says so. */
    e.preventDefault();
    if (wait) { clearTimeout(wait); wait = null; }
    certAutoNo(part);
    go.disabled = false;
    said.className = 'said';
    said.textContent = '';
    try { history.replaceState(null, '', location.pathname + '?nocert' + location.hash); } catch (e2) { }
    pw.parentNode.hidden = true;
    if ($('in-name')) $('in-name').focus();
  };
  /* Not going by itself in this tab (refused, signed out, ?nocert, tried): no link to stop it. */
  if (pw && !certAutoMay(part, box.dataset.auto === '1', words, location.search, Date.now())) pw.parentNode.hidden = true;
  return function () {
    if (!certAutoMay(part, box.dataset.auto === '1', words, location.search, Date.now())) return false;
    var st = certAutoRead(part);
    st.at.push(Date.now());
    certAutoWrite(part, st);
    /* A moment to read it - and to press "Use a password instead" before the chooser opens. */
    go.disabled = true;
    said.className = 'said';
    said.textContent = 'Going to your certificate…';
    wait = setTimeout(function () { wait = null; leave(); }, 700);
    return true;
  };
}

/* ---- the card watched (1.0.113; 1.0.114 as the kit "card-removal-watch") ------------------------
   No browser tells a page that a smart card or a YubiKey was taken out; the only sure sign is that
   the card can no longer sign. A sign-in made with a certificate, in a part that watches the card
   (ME.card / PORTAL_ME.card - absent otherwise, and then nothing here runs), loads a picture from
   the certificate's port every few seconds - a new connection (nginx keeps no TLS session and no
   connection there then), so the card has to sign it. The picture's width is the answer: 1 the
   card is there; 2 it is out and the sign-in waits (grace: the notice, its countdown); 3, 4, 5
   the sign-in ended just now (another card, taken out, not put back in time); 6 no cookie came
   with the check - said to the server over 443 at once (?api=cert-lost, why nocookie); 7 this
   browser cannot be checked (1.0.114, the kit's 3rd edition - a safety net: no check in the
   background ever found the card here - a browser that signs nothing for a page in the
   background): the sign-in is not watched, the page says so and checks only once a minute (and
   when it wakes) - one that
   finds the card watches it again (1.0.115); 8 try later (nginx: too many checks, PHP or the
   daemon not answering - 1.0.115): neither out nor unable, asked again at the next tick; none at
   all - the handshake failed (nothing to sign it with) or the sign-in is over - asked once more
   1.5 s later, then said to the server over 443 (?api=cert-lost, why nopicture - or timeout, none
   within 20 s), which holds or ends it and writes why. A check still waiting after 4 s (1.0.115,
   the kit's 4th edition: Windows' "Insert a smart card", the browser's certificate chooser): the
   countdown at once (grace), behind that window, and the server told (why waiting) - the card
   out only for a browser proven to be checked; else the notice taken down again. A check the
   page's own policy blocked (securitypolicyviolation - a CSP header of the web server or a proxy
   in front): said as such (why csp), never the card out nor "cannot be checked". A picture asked with crossorigin
   "use-credentials" (1.0.115): the browser says its Origin, and only this name's page is
   answered - the page's policy lets that one address in for images, only for a watched sign-in. Kind to the card: one check at a time; one for all the tabs of this browser
   (localStorage - a tab whose neighbour found the card a moment ago takes its answer, one that
   finds it out tells the others); out, checked every 5 s - 10 s after a check that waited on a
   window of the card's (its PIN, "Insert a smart card"). Asleep is not out: a page woken
   (visibilitychange, pageshow, focus, online) checks at once - the server holds the sign-in of a
   page that stopped checking until a check finds the card. Signed out for the card, the sign-in
   page says why by a word of this tab's own (sessionStorage: out, late, other), never by the
   address, and tries nothing by itself. */
var CARD = null;
var CARD_WORDS = {
  out: 'Signed out: the card you signed in with was taken out.',
  late: 'Signed out: the card you signed in with was not put back in time.',
  other: 'Signed out: another card than the one you signed in with was offered.'
};
/* The sign-in page: why this tab was signed out for its card - a word of its own, said once. */
function cardSaidOnSignIn(part) {
  var w = '';
  try {
    w = sessionStorage.getItem('acme.card.out.' + part) || '';
    if (w) sessionStorage.removeItem('acme.card.out.' + part);
  } catch (e) { w = ''; }
  return CARD_WORDS.hasOwnProperty(w) ? CARD_WORDS[w] : '';
}
function cardShared() {
  if (!CARD) return null;
  try { var v = JSON.parse(localStorage.getItem(CARD.key) || 'null'); return v && typeof v.t === 'number' ? v : null; } catch (e) { return null; }
}
function cardShare(v) {
  try { localStorage.setItem(CARD.key, JSON.stringify(v)); } catch (e) { }
}
/* A question refused because the card is out (423, code card): checked at once - true when this
   page watches the card (the notice says it, nothing else does). */
function cardLockedSaid() {
  if (!CARD) return false;
  if (CARD.unable) {
    /* Not watched here (this browser cannot be checked), yet refused for its card: the server
       watches it again ("A browser that cannot be checked" made Sign out, hunt P round 3) - the
       page loaded again, to watch it (or asked to be, with changes not saved). */
    if (!CARD.done && !window.CARD_RELOADING) { window.CARD_RELOADING = true; cardReload(); }
    return true;
  }
  cardCheckNow();
  return true;
}
function cardCheckNow() { if (CARD && !CARD.busy && !CARD.done) cardNext(0); }
function cardNext(ms) {
  if (!CARD || CARD.done) return;
  var g = CARD.gen;
  clearTimeout(CARD.timer);
  CARD.timer = setTimeout(function () { if (CARD && g === CARD.gen) cardCheck(); }, ms);
}
function cardCheck() {
  var c = CARD && CARD.c, g = CARD && CARD.gen;
  if (!c || CARD.busy || CARD.done) return;
  /* Another tab of this browser checked a moment ago and the card was there: its answer is this one's. */
  var sh = cardShared();
  if (sh && sh.w === 1 && !CARD.out && !CARD.unable && Date.now() - sh.t >= 0 && Date.now() - sh.t < c.every * 600) {
    cardNext(c.every * 1000 - (Date.now() - sh.t) + 200 + Math.random() * 800);
    return;
  }
  var done = false, img = new Image(), began = Date.now(), to = null, wt = null;
  CARD.busy = true;
  var fin = function (w, late) {
    if (done) return;
    done = true;
    clearTimeout(to);
    img.onload = img.onerror = null;
    if (!CARD || g !== CARD.gen) return;
    CARD.busy = false;
    clearTimeout(wt);
    var took = Date.now() - began;
    if (w) CARD.csp = 0;                /* a picture came: no policy in the way */
    /* Try later (8): too many checks, or PHP or the daemon not answering - not the card. */
    if (w === 8) { cardNext(CARD.unable ? 60000 : CARD.out ? 5000 : c.every * 1000); return; }
    if (CARD.unable) {
      /* Not watched (this browser was found not to be checkable): found now - watched again. */
      if (w === 1) {
        CARD.unable = false;
        CARD.misses = 0;
        cardShare({t: Date.now(), w: 1});
        toast('The card is checked in this browser after all: this sign-in is watched again.', 'good');
        cardIn();
        return;
      }
      if (w === 3 || w === 4 || w === 5) { cardEnd(w === 3 ? 'other' : w === 5 ? 'late' : 'out'); return; }
      if (w === 2) { CARD.unable = false; cardOut(took, -1); return; }
      cardNext(60000);
      return;
    }
    if (w === 1 || w === 2) cardShare({t: Date.now(), w: w});
    if (w === 1) { CARD.misses = 0; cardIn(); return; }
    if (w === 2) { CARD.misses = 0; cardOut(took, -1); return; }
    if (w === 3 || w === 4 || w === 5) { cardEnd(w === 3 ? 'other' : w === 5 ? 'late' : 'out'); return; }
    if (w === 7) { cardUnable(); return; }
    /* No picture at all: the handshake failed (nothing to sign it with), or the sign-in is over.
       Once more after a moment - one lost connection is not a card taken out; then the server is
       told (it holds or ends the sign-in, or - never found in this browser - leaves it unwatched,
       and says so in the events). 6: the picture came, but no cookie with it - told at once. */
    CARD.misses += 1;
    if (w !== 6 && CARD.misses < 2 && !CARD.out) { cardNext(1500); return; }
    CARD.misses = 0;
    CARD.busy = true;
    fetch('?api=cert-lost', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
                             /* v: the page's kind of check (1.0.115: with its Origin) - a page of
                                1.0.114 says none, and is told to load itself again */
                             body: JSON.stringify({part: CARD.part, v: 2, why: w === 6 ? 'nocookie' : CARD.csp ? 'csp'
                                                   : late ? 'timeout' : 'nopicture'})})
      .then(cardAnswer)
      .then(function (x) {
        if (!CARD || g !== CARD.gen) return;
        CARD.busy = false;
        var st = String(x.d.state || '');
        if (st === 'gone') { cardEnd(String(x.d.why || '') in CARD_WORDS ? String(x.d.why) : (CARD.out ? 'late' : 'out')); return; }
        if (st === 'locked') { cardShare({t: Date.now(), w: 2}); cardOut(took, Number(x.d.left)); return; }
        if (st === 'unable') { cardUnable(); return; }
        if (st === 'none') { cardGone(); return; }   /* signed out otherwise */
        if (st === 'unwatched' || x.status === 404) { cardStop(); return; }
        /* 'unknown' (the port not served on this node), the daemon not answering: again later */
        cardNext(CARD.out ? 5000 : Math.max(5000, c.every * 1000));
      }, function () {
        if (!CARD || g !== CARD.gen) return;
        CARD.busy = false;
        /* These pages do not answer either: the network, not the card - asked again later. */
        cardNext(Math.max(5000, c.every * 1000));
      });
  };
  /* A check left without an answer for 20 s counts as none (fail closed); the browser may still
     wait on a window of the card's - no new check starts until this one is over. */
  to = setTimeout(function () { fin(0, true); }, 20000);
  /* Waiting after 4 s (1.0.115, the kit's 4th edition): a window of the card's holds the check -
     Windows' "Insert a smart card", the browser's certificate chooser. The countdown at once
     (grace), behind that window, and the server told: the card out for a browser proven to be
     checked (signout: ended), nothing for one not yet - its first check may wait on the PIN with
     the card in - and then the notice taken down again (its own countdown is not to end a sign-in
     the server holds nothing against). The check itself goes on: OK pressed with the card back,
     it answers 1 px and the notice goes. Not shared with the other tabs (each would start a
     handshake - and a window - of its own). */
  wt = setTimeout(function () {
    if (done || !CARD || g !== CARD.gen || CARD.done || CARD.out || CARD.unable) return;
    var drawn = 0;
    if (c.mode === 'grace') {
      drawn = CARD.out = began;
      cardLayer(true);
    }
    var undo = function () {
      if (!CARD || g !== CARD.gen || CARD.done || !drawn || CARD.out !== drawn) return;
      CARD.out = 0;
      cardLayer(false);
    };
    fetch('?api=cert-lost', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
                             body: JSON.stringify({part: CARD.part, v: 2, why: 'waiting'})})
      .then(cardAnswer)
      .then(function (x) {
        if (!CARD || g !== CARD.gen || CARD.done) return;
        var st = String(x.d.state || '');
        if (st === 'gone') { cardEnd(String(x.d.why || '') in CARD_WORDS ? String(x.d.why) : 'out'); return; }
        if (st === 'none') { cardGone(); return; }
        if (st === 'locked') {
          /* The check answered meanwhile (the card back): the server told at once. */
          if (done) { if (!CARD.out) cardCheckNow(); return; }
          var left = Number(x.d.left);
          if (c.mode === 'grace' && left >= 0) { CARD.out = Date.now() - Math.max(0, c.grace - left) * 1000; cardLayer(true); }
          return;
        }
        undo();
      }, undo);
  }, 4000);
  /* Its Origin said (1.0.115): the port answers this name's page only. A picture that failed so
     is asked once more without it - a node of 1.0.114 (an upgrade half way, the other node of a
     cluster) sends no CORS, and its answer is the card's as before; this version answers a
     picture without an Origin with one that says nothing (2 px high, never asked of the daemon):
     taken as none, as the first. A page of another name learns nothing either way. */
  var ask = function (cors) {
    img.onload = img.onerror = null;
    img = new Image();
    img.onload = function () {
      if (!cors && img.naturalHeight !== 1) { fin(0); return; }
      fin(img.naturalWidth >= 1 && img.naturalWidth <= 8 ? img.naturalWidth : 0);
    };
    img.onerror = function () { if (cors) ask(false); else fin(0); };
    if (cors) img.crossOrigin = 'use-credentials';
    img.src = CARD.url + Date.now();
  };
  ask(true);
}
/* The answer of ?api=cert-lost: {status, d}. */
function cardAnswer(r) {
  return r.json().then(function (d) { return {status: r.status, d: d || {}}; }, function () { return {status: r.status, d: {}}; });
}
/* The sign-in is gone on the server already (1.0.115, the kit's 4th edition: ended there - the
   card out too long while this tab slept, another node's sweep): the sign-in page says why and
   tries nothing by itself, as after any end for the card. */
function cardGone() {
  if (!CARD || CARD.done) return;
  var part = CARD.part, out = CARD.out;
  CARD.done = true;
  CARD.gen++;
  clearTimeout(CARD.timer);
  clearInterval(CARD.tick);
  try {
    krbSignedOut(part);
    certAutoNo(part);
    if (out) sessionStorage.setItem('acme.card.out.' + part, 'late');
  } catch (e) { }
  location.reload();
}
function cardIn() {
  /* Drawn while out or held (whoami gave it no role then): drawn again, now that the card is here. */
  if (CARD.reload) { CARD.done = true; location.reload(); return; }
  if (CARD.out) {
    CARD.out = 0;
    cardLayer(false);
    toast('The card is back.', 'good');
  }
  cardNext(CARD.c.every * 1000);
}
function cardOut(took, left) {
  var c = CARD.c;
  if (c.mode === 'signout') { cardEnd('out'); return; }
  if (!CARD.out) CARD.out = Date.now() - (left >= 0 ? Math.max(0, c.grace - left) * 1000 : 0);
  if (c.grace - Math.floor((Date.now() - CARD.out) / 1000) <= 0) { cardEnd('late'); return; }
  cardLayer(true);
  /* Asked again every 5 s; after a check that waited on a window of the card's, 10 s. */
  cardNext(took > 4000 ? 10000 : 5000);
}
function cardStop() {
  if (!CARD) return;
  CARD.done = true;
  clearTimeout(CARD.timer);
  cardLayer(false);
}
/* This browser cannot have its card checked (1.0.114, the kit's 3rd edition - a safety net, 1.0.115:
   the iPad it was first seen on was a CSP header blocking the check): no check in the background
   has ever found the card here - a browser that signs nothing for a page in the background,
   though the card is in. The server leaves the sign-in unwatched (the setting "A
   browser that cannot be checked"): the page says so - and still checks once a minute and when
   it wakes (1.0.115): a check that finds the card watches the sign-in again. The other tabs
   learn it at their next check. `quiet`: the page loaded so (said once already). */
function cardUnable(quiet) {
  if (!CARD || CARD.done) return;
  var was = CARD.unable;
  CARD.unable = true;
  CARD.out = 0;
  CARD.misses = 0;
  cardLayer(false);
  cardNext(60000);
  window.CARD_UNABLE = true;
  if (was || quiet) return;
  cardShare({t: Date.now(), w: 7});
  toast('This browser cannot have the card checked: this sign-in is not watched.', 'warn');
  /* Said for longer than a toast's usual 3 s: the person is to read why. */
  var tn = $('toast');
  if (tn) {
    clearTimeout(tn._away);
    tn._away = setTimeout(function () { tn.className = 'toast warn'; }, 12000);
  }
}
function cardLayer(on) {
  if (!on) {
    clearInterval(CARD.tick);
    CARD.tick = null;
    var o = $('card-lock');
    if (o) o.remove();
    Array.prototype.forEach.call(document.body.children, function (n) { if (n.dataset && n.dataset.cardInert) { n.inert = false; delete n.dataset.cardInert; } });
    /* The focus back where it was before the notice (1.0.115): the box half typed in a popup. */
    var was = CARD.focus;
    CARD.focus = null;
    if (o && was && was !== document.body && was.isConnected && typeof was.focus === 'function') {
      try { was.focus({preventScroll: true}); } catch (e) { }
    }
    return;
  }
  if (!$('card-lock')) {
    /* The notice (design B): the seconds left, large, in a ring that empties as they go. */
    var o2 = el('div', 'card-lock');
    o2.id = 'card-lock';
    var box = el('div', 'card-lock-box');
    box.setAttribute('role', 'alertdialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-labelledby', 'card-lock-h');
    box.setAttribute('aria-describedby', 'card-lock-left');
    var ring = el('div', 'card-lock-ring');
    var whole = 2 * Math.PI * 60;
    ring.innerHTML = '<svg viewBox="0 0 132 132" aria-hidden="true"><circle class="card-lock-track" cx="66" cy="66" r="60"/>'
      + '<circle class="card-lock-arc" cx="66" cy="66" r="60" stroke-dasharray="' + whole.toFixed(2) + '" stroke-dashoffset="0"/></svg>';
    var mid = el('div', 'card-lock-mid');
    var n = noI18n(el('div', 'card-lock-n', ''));
    n.id = 'card-lock-n';
    mid.appendChild(n);
    /* The word agrees with the number (1.0.115): "1 sekunda", "3 sekundy", "30 sekund". */
    var unit = el('div', 'card-lock-unit', '');
    unit.id = 'card-lock-unit';
    mid.appendChild(unit);
    ring.appendChild(mid);
    box.appendChild(ring);
    var h = el('h2', '', 'Put the card back');
    h.id = 'card-lock-h';
    box.appendChild(h);
    box.appendChild(el('p', 'card-lock-why', 'The smart card or YubiKey was taken out, so this sign-in is locked. Put it back - the page goes on where you left off.'));
    var left = el('p', 'card-lock-left', '');
    left.id = 'card-lock-left';
    box.appendChild(left);
    /* Cancel in that window (1.0.115, the kit's 4th edition): Chrome and Edge then offer no
       certificate to this port until they are closed and opened again - no page can change it. */
    box.appendChild(el('p', 'card-lock-hint', 'A window asking for the smart card: put the card back and press OK there - not Cancel. After Cancel the browser offers no card here until it is closed and opened again.'));
    var row = el('div', 'btnrow card-lock-btns');
    var out = cmdButton('Sign out', 'out', 'danger');
    out.id = 'card-lock-out';
    out.onclick = function () { cardEnd('', true); };
    row.appendChild(out);
    box.appendChild(row);
    o2.appendChild(box);
    /* Nothing behind it reachable - by the mouse or the keyboard. */
    CARD.focus = document.activeElement;
    Array.prototype.forEach.call(document.body.children, function (x) { if (!x.inert) { x.inert = true; x.dataset.cardInert = '1'; } });
    document.body.appendChild(o2);
    CARD.n = n; CARD.left = left; CARD.arc = ring.querySelector('.card-lock-arc'); CARD.whole = whole;
    setTimeout(function () { try { out.focus(); } catch (e) { } }, 50);
  }
  /* Drawn every second, whatever the checks do. */
  var draw = function () {
    if (!CARD || !CARD.out || CARD.done) return;
    var s = Math.max(0, CARD.c.grace - Math.floor((Date.now() - CARD.out) / 1000));
    CARD.n.textContent = String(s);
    var u = $('card-lock-unit'), w = nWord(s, 'second(s)');
    if (u) u.textContent = w === 'second(s)' ? (s === 1 ? 'second' : 'seconds') : w;
    CARD.left.textContent = 'Signed out in ' + s + ' s unless the card is back';
    if (CARD.arc) CARD.arc.setAttribute('stroke-dashoffset', (CARD.whole * (1 - s / Math.max(1, CARD.c.grace))).toFixed(2));
    var o3 = $('card-lock');
    if (o3) o3.classList.toggle('late', s <= 10);
    if (s <= 0) cardEnd('late');
  };
  draw();
  if (!CARD.tick) CARD.tick = setInterval(draw, 1000);
}
/* The end: this tab's word kept for the sign-in page (and given to the other tabs), nothing tried
   by itself there, the sign-in ended on the server, the sign-in page. `asked`: Sign out pressed. */
function cardEnd(why, asked) {
  if (!CARD || CARD.done) return;
  var part = CARD.part;
  CARD.done = true;
  CARD.gen++;
  clearTimeout(CARD.timer);
  clearInterval(CARD.tick);
  try {
    krbSignedOut(part);
    certAutoNo(part);
    if (why && CARD_WORDS.hasOwnProperty(why)) sessionStorage.setItem('acme.card.out.' + part, why);
  } catch (e) { }
  if (why) cardShare({t: Date.now(), w: 0, end: why});
  var go = function () { location.replace(location.pathname); };
  var out = function () { api('logout', {}).then(go, go); };
  if (why !== 'late') { out(); return; }
  /* Not back in time: the server told first - it ends the sign-in itself and says why in the
     events (a second or so later if its clock of the card's time out is behind this page's). */
  var tell = function (again) {
    fetch('?api=cert-lost', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
                             body: JSON.stringify({part: part, v: 2})})
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (again && d && d.state === 'locked' && Number(d.left) <= 5) { setTimeout(function () { tell(false); }, (Number(d.left) + 1) * 1000); return; }
        out();
      }, out);
  };
  tell(true);
}
/* Switched on while the page was open (1.0.114): learnt within a minute, the page then loaded
   again - its policy lets the check's picture in only from then on (or asked to be, with changes
   not saved). Only a sign-in made with a certificate is ever watched. */
function cardLater(card, part) {
  if (CARD || !card || !card.port) return;
  cardReload();
}
function cardReload() {
  var unsaved = (typeof DIRTY === 'object' && DIRTY && Object.keys(DIRTY).length) ||
                (typeof PENDING === 'object' && PENDING && Object.keys(PENDING).length);
  if (!unsaved) { location.reload(); return; }
  if (!window.CARD_LATER_SAID) {
    window.CARD_LATER_SAID = true;
    toast('The card you signed in with is watched from now on - save and reload the page.', 'warn');
  }
}
function cardWatchStart(card, part) {
  if (CARD || !card || typeof card !== 'object' || !card.port || location.protocol !== 'https:') return;
  var mode = card.watch === 'lock' ? 'grace' : String(card.watch || '');
  if (mode !== 'signout' && mode !== 'grace') return;
  CARD = {c: {mode: mode, every: Math.max(5, Number(card.every) || 15), grace: Math.max(1, Number(card.grace) || 30)},
          part: part, gen: 0, timer: null, tick: null, busy: false, misses: 0, out: 0, done: false, unable: false,
          key: 'acme.card.check.' + part, reload: !!(card.locked || card.stale),
          /* location.hostname as it is - an IPv6 address has its brackets already */
          origin: 'https://' + location.hostname + ':' + Number(card.port), csp: 0,
          url: 'https://' + location.hostname + ':' + Number(card.port) + (part === 'admin' ? '/admin/' : '/') + '?api=cert-alive&t='};
  if (card.unable) { cardUnable(true); return; }
  if (card.locked) cardOut(0, Number(card.left));
  /* The first check soon: a card taken out while the page loaded is seen at once (and a sign-in
     held while its page slept is let go as soon as the card is found). */
  cardNext(card.locked || card.stale ? 300 : 1500);
}
/* The page woken (a tablet unlocked, the browser brought back, the network back): checked at
   once - a page asleep checks nothing, and the server holds the sign-in until a check finds the
   card. */
['visibilitychange', 'pageshow', 'focus', 'online'].forEach(function (ev) {
  (ev === 'visibilitychange' ? document : window).addEventListener(ev, function () {
    if (document.hidden || !CARD || CARD.busy || CARD.done) return;
    var sh = cardShared();
    if (!sh || Date.now() - sh.t > 2000 || sh.w !== 1) cardCheckNow();
  });
});
/* The page's own policy blocked the check (1.0.115, the kit's 4th edition): a CSP header of the
   web server or a proxy in front beside the page's - a browser holds to both. Kept until a picture
   comes; the check's failure is then said as such (why csp). */
document.addEventListener('securitypolicyviolation', function (e) {
  if (!CARD || CARD.done) return;
  var u = String(e.blockedURI || '');
  if (u.indexOf(CARD.origin) === 0) CARD.csp = Date.now();
});
/* Another tab saw the card out, or the sign-in ended: this one checks at once - or ends too. */
window.addEventListener('storage', function (e) {
  if (!CARD || CARD.done || e.key !== CARD.key) return;
  var v = cardShared();
  if (v && v.end && CARD_WORDS.hasOwnProperty(v.end)) { cardEnd(v.end); return; }
  if (v && v.w === 7) { cardUnable(); return; }
  if (v && (v.w !== 1 || CARD.unable)) cardCheckNow();
});
(function () {
  var go = function () {
    var admin = /\/admin\//.test(location.pathname);
    var me = admin ? (typeof ME === 'object' ? ME : null) : (typeof PORTAL_ME === 'object' ? PORTAL_ME : null);
    if (!me) return;
    if (me.card) { cardWatchStart(me.card, admin ? 'admin' : 'portal'); return; }
    /* Not watched now: a sign-in made with a certificate asks again once a minute whether it is
       (the administration's whoami says how it was made; the portal's page learns it from its
       first question refused - 423, code card - and loads itself again). */
    if (!admin || me.how !== 'certificate') return;
    var asked = Date.now();
    setInterval(function () {
      if (CARD || document.hidden || Date.now() - asked < 55000) return;
      asked = Date.now();
      fetch('?api=whoami', {credentials: 'same-origin'}).then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) { if (d && d.who && d.who.card) cardLater(d.who.card, 'admin'); }, function () { });
    }, 30000);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go);
  else setTimeout(go, 0);
})();

/* ==========================================================================
   Pick from the directory (1.0.128)
   ==========================================================================
   A small search button beside a box that holds a name of the directory - a group's DN in a
   setting, a person's login, a team member's group:NAME - opening a popover that asks the
   directory as one types (the administration's /api/dir/search, the portal's dir-search, the
   same search as the team member picker) and puts what is picked into the box in the form the
   box already takes: one value, or one more line of a list. What is typed by hand works as it
   did (wildcards too); the button is only an addition. It is drawn only for those who may ask
   the directory: a certificate administrator or a full one in the administration; on the
   portal only where the caller says so (those who manage a team's members).

     dirPickButton(input, {kinds: ['user'] | ['group'] | ['user', 'group'],
                     format: 'dn' | 'login' | 'who' | function (row, kind),
                     list: '' (one value) | 'dnlist' (; or new lines) | 'lines' | 'comma',
                     directory: name | function () - the administration's directory to ask,
                     has / toggle: function (row, kind) - a list of the caller's own,
                     picked: function (row, kind) - told after the box was filled,
                     quiet: true - only 'change' is sent to the box, not 'input',
                     after: element - the button goes right after it, the box is not wrapped,
                     id, title, may}) */
var DIRPICK = {open: null};
function dirPickPortal() { return !/\/admin\//.test(location.pathname); }
function dirPickMay(opts) {
  if (opts && opts.may !== undefined) return !!opts.may;
  if (dirPickPortal()) return false;
  return typeof ME === 'object' && !!ME && (ME.role === 'fulladmin' || ME.role === 'certadmin');
}
function dirPickSearch(q, kind, opts) {
  if (dirPickPortal()) return api('dir-search&kind=' + kind + '&q=' + encodeURIComponent(q));
  var d = typeof opts.directory === 'function' ? opts.directory() : opts.directory;
  return api('dir/search&q=' + encodeURIComponent(q) + '&kind=' + kind + '&limit=20'
             + (d ? '&directory=' + encodeURIComponent(d) : ''));
}
/* What goes into the box for a row found: the form the box already takes. */
function dirPickValue(r, kind, format) {
  if (typeof format === 'function') return String(format(r, kind) || '');
  if (format === 'dn') return String(r.dn || r.who || '');
  if (format === 'login') return kind === 'group' ? String(r.who || '') : String(r.upn || r.sam || r.who || '');
  return String(r.who || r.dn || '');
}
function dirPickItems(v, list) {
  var re = list === 'comma' ? /,/ : (list === 'lines' ? /\n/ : /[;\n]/);
  return String(v || '').split(re).map(function (x) { return x.trim(); }).filter(Boolean);
}
function dirPickJoin(items, input, list) {
  if (list === 'comma') return items.join(', ');
  if (list === 'lines') return items.join('\n');
  /* in the separator the box already uses, as the administrators' groups do (agToggle) */
  var v = String(input.value || '');
  return items.join(/\n/.test(v) || (input.tagName === 'TEXTAREA' && !/;/.test(v)) ? '\n' : '; ');
}
/* A line of a list that stands for this row: its DN, its name, its login - any case. */
function dirPickSame(line, r) {
  var l = String(line || '').trim().toLowerCase();
  return [r.dn, r.who, r.cn, r.upn, r.sam, r.cn ? 'group:' + r.cn : ''].some(function (x) {
    return x && String(x).toLowerCase() === l;
  });
}
function dirPickTold(input, quiet) {
  /* quiet: the box's own search as one types is not set off by what was picked */
  if (!quiet) input.dispatchEvent(new Event('input', {bubbles: true}));
  input.dispatchEvent(new Event('change', {bubbles: true}));
}
function dirPickClose() {
  var o = DIRPICK.open;
  if (!o) return;
  DIRPICK.open = null;
  clearInterval(o.timer);
  document.removeEventListener('mousedown', o.outside, true);
  document.removeEventListener('keydown', o.keys, true);
  window.removeEventListener('scroll', o.place, true);
  window.removeEventListener('resize', o.place);
  if (o.pop.parentNode) o.pop.parentNode.removeChild(o.pop);
  o.btn.setAttribute('aria-expanded', 'false');
  o.btn.classList.remove('on');
}
function dirPickOpen(btn, input, opts) {
  dirPickClose();
  var kinds = opts.kinds && opts.kinds.length ? opts.kinds : ['user', 'group'];
  var kind = kinds[0];
  var multi = !!(opts.list || opts.toggle);
  var pop = el('div', 'dpk-pop');
  pop.id = 'dpk-pop';
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-label', 'Pick from the directory');
  var head = el('div', 'dpk-head');
  head.appendChild(el('b', 'dpk-title', opts.title || (kinds.length > 1 ? 'Pick from the directory'
    : (kind === 'group' ? (multi ? 'Pick groups from the directory' : 'Pick a group from the directory')
      : (multi ? 'Pick people from the directory' : 'Pick a person from the directory')))));
  var x = iconButton('close', 'Close');
  x.classList.add('dpk-x');
  x.onclick = function () { dirPickClose(); input.focus(); };
  head.appendChild(x);
  pop.appendChild(head);
  var row = el('div', 'dpk-ask');
  var find = el('label', 'dpk-find');
  find.innerHTML = iconMarkup('search', 15);
  var q = el('input', 'dpk-q');
  q.type = 'search';
  q.id = 'dpk-q';
  q.autocomplete = 'off';
  q.spellcheck = false;
  q.placeholder = kind === 'group' && kinds.length === 1 ? 'Part of a group’s name' : 'Part of a name, a login or a mail';
  q.setAttribute('aria-label', 'Search the directory');
  find.appendChild(q);
  row.appendChild(find);
  var seg = null;
  if (kinds.length > 1) {
    seg = el('div', 'dpk-seg');
    seg.setAttribute('role', 'radiogroup');
    kinds.forEach(function (k) {
      var b = el('button', 'dpk-segb' + (k === kind ? ' on' : ''));
      b.type = 'button';
      b.dataset.kind = k;
      b.setAttribute('role', 'radio');
      b.setAttribute('aria-checked', k === kind ? 'true' : 'false');
      b.innerHTML = iconMarkup(k === 'group' ? 'people' : 'person', 14);
      b.appendChild(el('span', '', k === 'group' ? 'Groups' : 'People'));
      b.onclick = function () {
        if (kind === k) return;
        kind = k;
        Array.prototype.forEach.call(seg.children, function (c) {
          c.classList.toggle('on', c === b);
          c.setAttribute('aria-checked', c === b ? 'true' : 'false');
        });
        ask();
        q.focus();
      };
      seg.appendChild(b);
    });
    row.appendChild(seg);
  }
  pop.appendChild(row);
  var list = el('div', 'dpk-list');
  list.setAttribute('role', 'listbox');
  if (multi) list.setAttribute('aria-multiselectable', 'true');
  pop.appendChild(list);
  var said = el('div', 'dpk-said', 'Type at least two letters.');
  said.setAttribute('aria-live', 'polite');
  pop.appendChild(said);
  var foot = el('div', 'dpk-foot');
  var count = el('span', 'dpk-count');
  foot.appendChild(el('span', 'dpk-hint', multi ? 'Each one picked goes into the box; picked again, it comes out.'
    : 'Typing the name by hand works as before.'));
  if (multi) {
    foot.appendChild(count);
    var done = cmdButton('Done', 'check', 'small primary');
    done.classList.add('dpk-done');
    done.onclick = function () { dirPickClose(); input.focus(); };
    foot.appendChild(done);
  }
  pop.appendChild(foot);
  document.body.appendChild(pop);

  var has = function (r, k) {
    if (opts.has) return !!opts.has(r, k);
    return dirPickItems(input.value, opts.list).some(function (line) { return dirPickSame(line, r); });
  };
  var paintCount = function () {
    if (!multi) return;
    var n = list.querySelectorAll('.dpk-it.on').length;
    count.textContent = n ? '{0} of these in the box'.replace('{0}', n) : '';
  };
  var take = function (r, k, it) {
    var v = dirPickValue(r, k, opts.format);
    if (!v) return;
    if (opts.toggle) {
      opts.toggle(r, k);
    } else if (multi) {
      var items = dirPickItems(input.value, opts.list);
      var was = items.some(function (line) { return dirPickSame(line, r); });
      items = was ? items.filter(function (line) { return !dirPickSame(line, r); }) : items.concat([v]);
      input.value = dirPickJoin(items, input, opts.list);
      dirPickTold(input, opts.quiet);
    } else {
      input.value = v;
      dirPickTold(input, opts.quiet);
    }
    if (multi) {
      var on = has(r, k);
      it.classList.toggle('on', on);
      it.setAttribute('aria-selected', on ? 'true' : 'false');
      paintCount();
    } else {
      dirPickClose();
      input.focus();
    }
    if (opts.picked) opts.picked(r, k);
  };
  var gen = 0;
  var fail = function (e) {
    clear(list);
    said.className = 'dpk-said bad';
    clear(said);
    var st = e && e.status;
    if (st === 404) said.appendChild(el('span', '', 'No directory is set up to search - type the name by hand.'));
    else if (st === 403) said.appendChild(el('span', '', 'You may not search the directory here - type the name by hand.'));
    else {
      said.appendChild(el('span', '', 'The directory could not be searched - type the name by hand.'));
      var m = String((e && e.message) || e || '');
      if (m) { said.appendChild(document.createTextNode(' ')); said.appendChild(el('span', 'dpk-why', m)); }
    }
  };
  var draw = function (rows, more) {
    clear(list);
    said.className = 'dpk-said';
    said.textContent = rows.length ? (more ? 'More are there - type more of the name.' : '') : 'Nothing found.';
    rows.forEach(function (r) {
      var v = dirPickValue(r, kind, opts.format);
      var it = el('button', 'dpk-it');
      it.type = 'button';
      it.setAttribute('role', 'option');
      it.dataset.v = v;
      var av = el('span', 'dpk-av' + (kind === 'group' ? ' group' : ''));
      av.innerHTML = iconMarkup(kind === 'group' ? 'people' : 'person', 15);
      it.appendChild(av);
      var w = el('span', 'dpk-w');
      /* names and values of the directory: never translated */
      w.appendChild(noI18n(el('b', '', r.display || r.cn || r.sam || r.who || r.dn)));
      var sub = kind === 'group' ? (r.description || '') : [r.upn || r.sam, r.mail].filter(Boolean).join(' · ');
      if (sub) w.appendChild(noI18n(el('span', 'dpk-sub', sub)));
      if (r.dn) w.appendChild(noI18n(el('span', 'dpk-dn', r.dn)));
      else if (kind === 'group' && r.who) w.appendChild(noI18n(el('span', 'dpk-dn', r.who)));
      it.appendChild(w);
      if (kind !== 'group') {
        /* the account's state: words of the page, so translated */
        it.appendChild(el('span', 'tag ' + (r.disabled ? 'crit' : 'ok') + ' dpk-state', r.disabled ? 'switched off' : 'active'));
      }
      var ck = el('span', 'dpk-ck');
      ck.innerHTML = iconMarkup('check', 15);
      it.appendChild(ck);
      if (multi) {
        var on = has(r, kind);
        it.classList.toggle('on', on);
        it.setAttribute('aria-selected', on ? 'true' : 'false');
      }
      it.onclick = function () { take(r, kind, it); };
      list.appendChild(it);
    });
    paintCount();
    place();
  };
  var ask = function () {
    var w = q.value.trim(), mine = ++gen;
    if (w.length < 2) {
      /* asked with nothing: says at once whether there is a directory to search at all */
      if (mine === 1) {
        dirPickSearch('', kind, opts).then(function () {
          if (mine === gen) { clear(list); said.className = 'dpk-said'; said.textContent = 'Type at least two letters.'; }
        }).catch(function (e) { if (mine === gen) fail(e); });
        return;
      }
      clear(list);
      said.className = 'dpk-said';
      said.textContent = 'Type at least two letters.';
      place();
      return;
    }
    said.className = 'dpk-said';
    said.textContent = 'Asking the directory…';
    list.classList.add('busy');
    dirPickSearch(w, kind, opts).then(function (d) {
      if (mine !== gen) return;
      list.classList.remove('busy');
      draw(d.rows || [], !!d.more);
    }).catch(function (e) {
      if (mine !== gen) return;
      list.classList.remove('busy');
      fail(e);
      place();
    });
  };
  var later = debounce(ask, 300);
  q.addEventListener('input', later);
  q.addEventListener('keydown', function (e) {
    if (e.key === 'ArrowDown') { var f = list.querySelector('.dpk-it'); if (f) { e.preventDefault(); f.focus(); } }
    else if (e.key === 'Enter') { e.preventDefault(); ask(); }
  });
  list.addEventListener('keydown', function (e) {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    var all = Array.prototype.slice.call(list.querySelectorAll('.dpk-it'));
    var at = all.indexOf(document.activeElement);
    e.preventDefault();
    if (e.key === 'ArrowUp' && at <= 0) { q.focus(); return; }
    var to = all[Math.max(0, Math.min(all.length - 1, at + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (to) to.focus();
  });
  /* over the page, never inside the box's card or popup: nothing under it gets a scrollbar */
  var place = function () {
    if (!btn.isConnected || !btn.getClientRects().length) { dirPickClose(); return; }
    var r = btn.getBoundingClientRect(), vw = document.documentElement.clientWidth || window.innerWidth;
    var vh = window.innerHeight;
    var w = Math.min(440, vw - 16);
    pop.style.width = w + 'px';
    pop.style.left = Math.max(8, Math.min(r.right - w, vw - w - 8)) + 'px';
    var h = pop.offsetHeight, below = vh - r.bottom - 8, above = r.top - 8;
    var top = h <= below || below >= above ? r.bottom + 6 : r.top - 6 - h;
    pop.style.top = Math.max(8, Math.min(top, vh - h - 8)) + 'px';
  };
  var outside = function (e) {
    if (!pop.contains(e.target) && !btn.contains(e.target)) dirPickClose();
  };
  var keys = function (e) {
    if (!DIRPICK.open || !pop.contains(document.activeElement)) {
      if (e.key === 'Escape' && DIRPICK.open) { e.preventDefault(); e.stopPropagation(); dirPickClose(); }
      return;
    }
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); dirPickClose(); input.focus(); return; }
    if (e.key === 'Tab') {
      /* round inside the popover - the popup under it keeps its own round */
      var inside = Array.prototype.filter.call(pop.querySelectorAll('button, input'),
        function (n) { return !n.disabled && n.getClientRects().length; });
      var at = inside.indexOf(document.activeElement);
      e.preventDefault();
      e.stopPropagation();
      var to = inside[(at + (e.shiftKey ? -1 : 1) + inside.length) % inside.length];
      if (to) to.focus();
    }
  };
  DIRPICK.open = {pop: pop, btn: btn, outside: outside, keys: keys, place: place,
                  timer: setInterval(function () { if (!btn.isConnected || !btn.getClientRects().length) dirPickClose(); }, 400)};
  btn.setAttribute('aria-expanded', 'true');
  btn.classList.add('on');
  setTimeout(function () { if (DIRPICK.open && DIRPICK.open.pop === pop) document.addEventListener('mousedown', outside, true); }, 0);
  document.addEventListener('keydown', keys, true);
  window.addEventListener('scroll', place, true);
  window.addEventListener('resize', place);
  place();
  ask();
  setTimeout(function () { q.focus(); }, 30);
}
function dirPickButton(input, opts) {
  opts = opts || {};
  if (!input || input._dirPick || input.disabled || !dirPickMay(opts)) return null;
  input._dirPick = true;
  var kinds = opts.kinds && opts.kinds.length ? opts.kinds : ['user', 'group'];
  var tip = kinds.length > 1 ? 'Pick from the directory: search people and groups and put the one picked here.'
    : (kinds[0] === 'group' ? 'Pick from the directory: search the groups and put the ones picked here.'
      : 'Pick from the directory: search people and put the one picked here.');
  var b = iconButton('search', tip);
  b.classList.add('dpk-btn');
  if (opts.id) b.id = opts.id;
  b.setAttribute('aria-label', 'Pick from the directory');
  b.setAttribute('aria-haspopup', 'dialog');
  b.setAttribute('aria-expanded', 'false');
  b.onclick = function (e) {
    e.preventDefault();
    if (DIRPICK.open && DIRPICK.open.btn === b) { dirPickClose(); return; }
    dirPickOpen(b, input, opts);
  };
  if (opts.after && opts.after.parentNode) {
    opts.after.parentNode.insertBefore(b, opts.after.nextSibling);
  } else {
    var host = input.parentNode && input.parentNode.classList && input.parentNode.classList.contains('qs-wrap') ? input.parentNode : input;
    if (!host.parentNode) return null;
    var row = el('div', 'dpk-wrap' + (input.tagName === 'TEXTAREA' ? ' tall' : ''));
    host.parentNode.insertBefore(row, host);
    row.appendChild(host);
    row.appendChild(b);
  }
  input._dirPickBtn = b;
  return b;
}
