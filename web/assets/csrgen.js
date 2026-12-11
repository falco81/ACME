/* A private key and its CSR (1.0.170) - made by acme, handed over, nothing kept: for an
   authority acme does not talk to, or a device that cannot make its own. The administration
   (Certificates → Key and CSR) and the enrolment pages share it; drawn as Show a certificate
   (certview.css's cards).

   window.ACME_CSRGEN.open({call: function (body) -> Promise}) - call sends the body to
   POST /api/certs/csrgen (the administration) or /api/portal/csrgen (the pages). */
(function () {
  'use strict';
  var G = window.ACME_CSRGEN = window.ACME_CSRGEN || {};
  /* its own icons, where the page has none of them */
  var OWN = {cert: '<rect x="3.5" y="4" width="17" height="12" rx="2"/><path d="M7.5 8h9M7.5 11h5"/>',
    server: '<rect x="3.5" y="4" width="17" height="7" rx="1.5"/><rect x="3.5" y="13" width="17" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    code: '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
    request: '<path d="M6 3.5h8l4 4v13H6z"/><path d="M14 3.5v4h4M9 12h6M9 15.5h6"/>',
    eye: '<path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>',
    wifi: '<path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a9.5 9.5 0 0 1 13 0M8.5 16a5 5 0 0 1 7 0"/><path d="M12 19.5h.01"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    list: '<path d="M9 6h11M9 12h11M9 18h11"/><path d="M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    people: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 13.5a6.5 6.5 0 0 1 3.5 6.5"/>'};
  Object.keys(OWN).forEach(function (k) { if (typeof ICONS !== 'undefined' && !ICONS[k]) ICONS[k] = OWN[k]; });
  var KEYS = [['rsa-2048', 'RSA 2048'], ['rsa-3072', 'RSA 3072'], ['rsa-4096', 'RSA 4096'],
    ['ec-256', 'EC P-256'], ['ec-384', 'EC P-384'], ['ed25519', 'Ed25519']];
  var USES = [['serverAuth', 'Web server (TLS server)', 'server'], ['clientAuth', 'Client sign-in (TLS client)', 'person'],
    ['emailProtection', 'E-mail (S/MIME)', 'mail'], ['codeSigning', 'Code signing', 'code']];
  var SUBJ = [['O', 'Organisation (O)', 'Acme s.r.o.'], ['OU', 'Department (OU)', 'IT'],
    ['L', 'City (L)', 'Olomouc'], ['ST', 'Region (ST)', 'Olomoucký kraj'], ['C', 'Country (C)', 'CZ'],
    ['emailAddress', 'E-mail in the subject', 'it@example.com']];

  function data(kind, cls, text) { return noI18n(el(kind, cls, text)); }
  function tr(w) { try { return (typeof i18nText === 'function' && i18nText(w)) || w; } catch (e) { return w; } }
  function icon(key, size, cls) {
    var s = el('span', cls || 'cv-ic');
    s.innerHTML = iconMarkup(key, size || 16);
    return s;
  }
  function cardOf(iconKey, title, sub) {
    var c = el('section', 'cv-card cg-card');
    var h = el('div', 'cg-card-h');
    h.appendChild(icon(iconKey, 16, 'cv-ic cg-card-ic'));
    var w = el('div', 'cg-card-w');
    w.appendChild(el('b', '', title));
    if (sub) w.appendChild(el('span', '', sub));
    h.appendChild(w);
    c.appendChild(h);
    return c;
  }
  function lines(text) {
    return String(text || '').split(/[\s,;]+/).map(function (x) { return x.trim(); }).filter(Boolean);
  }
  function save(text, name) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type: 'application/x-pem-file'}));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
  }

  var KEYINFO = {'rsa-2048': 'every device takes it', 'rsa-3072': 'stronger, still everywhere',
    'rsa-4096': 'strongest RSA, slower', 'ec-256': 'small and fast', 'ec-384': 'EC, stronger',
    'ed25519': 'modern - not every CA'};
  function text(kind, ph, cls) {
    var i = el(kind, cls || '');
    if (kind === 'input') i.type = 'text';
    i.placeholder = ph || '';
    i.spellcheck = false;
    i.autocomplete = 'off';
    return i;
  }
  function field(label, input, says, cls) {
    var w = el('div', 'cg-f' + (cls ? ' ' + cls : ''));
    var l = el('label', 'cg-l', label);
    if (!input.id) input.id = 'cg-' + Math.random().toString(36).slice(2, 9);
    l.htmlFor = input.id;
    w.appendChild(l);
    w.appendChild(input);
    if (says) w.appendChild(el('span', 'cg-s', says));
    return w;
  }
  function kindOf(n) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(n) || /:.*:/.test(n)) return 'ip';
    if (/^\*\./.test(n)) return 'wild';
    return 'dns';
  }

  var SANKINDS = [['dns', 'DNS', 'globe', 'www.example.com', 'A DNS name - it goes among the names above.'],
    ['ip', 'IP', 'wifi', '10.0.0.5', 'An IP address (v4 or v6) - it goes among the names above.'],
    ['email', 'E-mail', 'mail', 'jan.novak@example.com', 'An e-mail address (rfc822Name) - for signed and encrypted e-mail.'],
    ['uri', 'URI', 'link', 'https://example.com/id', 'A URI - an identity of a service or a device.'],
    ['upn', 'UPN', 'person', 'jan.novak@example.com', 'A Windows sign-in name (UPN) - for a smart card or a certificate sign-in.']];
  var EKUS = [['serverAuth', 'TLS server', 'a web site, an API, a mail or VPN server', 'globe'],
    ['clientAuth', 'TLS client', 'signs a person or a device in (VPN, Wi-Fi, mTLS)', 'person'],
    ['codeSigning', 'code signing', 'signs programs and scripts', 'code'],
    ['emailProtection', 'e-mail (S/MIME)', 'signed and encrypted e-mail', 'mail'],
    ['timeStamping', 'time stamping', 'time stamps of a signature', 'clock']];
  var PRESETS = [['Web server', 'globe', ['serverAuth']], ['A person', 'person', ['clientAuth', 'emailProtection']],
    ['A device or VPN', 'wifi', ['clientAuth']], ['Server and client', 'people', ['serverAuth', 'clientAuth']]];
  function sec(iconKey, title, sub) {
    var c = el('section', 'cp-rq-sec');
    var h = el('div', 'cp-rq-sh');
    h.appendChild(icon(iconKey, 16, 'cp-rq-sn'));
    var t = el('div', 'cp-rq-st');
    t.appendChild(el('b', '', title));
    if (sub) t.appendChild(el('span', '', sub));
    h.appendChild(t);
    c.appendChild(h);
    var b = el('div', 'cp-rq-sb');
    c.appendChild(b);
    c._b = b;
    return c;
  }
  function inputOf(ph, type) {
    var i = el('input');
    i.type = type || 'text';
    i.placeholder = ph || '';
    i.spellcheck = false;
    i.autocomplete = 'off';
    return i;
  }
  function kindOf(n) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(n) || /^[0-9a-f:]+:[0-9a-f:]*$/i.test(n)) return 'ip';
    return 'dns';
  }

  G.open = function (o) {
    o = o || {};
    var f = {sans: [], kind: 'email', cnPick: ''};
    var redraw = function () { };
    modal('Key and CSR', function (body) {
      body.classList.add('cg', 'cp-rq');
      var head = el('div', 'cg-hero');
      head.appendChild(icon('key', 24, 'cg-hero-ic'));
      var hw = el('div', 'cg-hero-w');
      hw.appendChild(el('h3', 'cg-hero-t', 'A private key and its request (CSR)'));
      hw.appendChild(el('span', 'cg-hero-s', 'Made here and handed to you. Send the CSR to your authority; the key stays with the server that will use the certificate.'));
      var pills = el('div', 'cg-pills');
      [['lock', 'Nothing is kept'], ['request', 'PEM, ready to send'], ['shield', 'RSA, EC or Ed25519']].forEach(function (p) {
        var x = el('span', 'cg-pill');
        x.appendChild(icon(p[0], 13));
        x.appendChild(el('span', '', p[1]));
        pills.appendChild(x);
      });
      hw.appendChild(pills);
      head.appendChild(hw);
      body.appendChild(head);
      var flow = el('div', 'cg-flow');
      body.appendChild(flow);

      /* 1 - its names */
      var s1 = sec('cert', 'Its names', 'The DNS names and addresses it is for - one per line.');
      f.names = el('textarea', 'cp-names cg-mono');
      f.names.rows = 3;
      f.names.spellcheck = false;
      f.names.placeholder = 'www.example.com\napp.example.com';
      s1._b.appendChild(f.names);
      s1._b.appendChild(el('span', 'cp-rq-hint', 'Any domain - wildcards too (*.example.com); an IP address as well.'));
      var cnb = el('div', 'cp-rq-cn');
      cnb.appendChild(el('span', 'cp-rq-k', 'Common name (CN)'));
      f.cnpick = el('div', 'cp-rq-cnpick');
      cnb.appendChild(f.cnpick);
      f.cn = inputOf('or type another - e.g. a person\'s name');
      cnb.appendChild(f.cn);
      cnb.appendChild(el('span', 'cp-rq-hint', 'Empty: the first name. A public CA takes only one of the names; an authority of your own any text.'));
      s1._b.appendChild(cnb);
      flow.appendChild(s1);

      /* 2 - names in the SAN by kind */
      var s2 = sec('list', 'Names in the SAN by kind', 'DNS names and addresses go among the names above; e-mail addresses, URIs and Windows sign-in names are added here - for a person\'s certificate (S/MIME, signing in).');
      var bar = el('div', 'cp-rq-sanbar');
      var tseg = el('div', 'cp-rq-tseg');
      var sanIn = inputOf('');
      sanIn.classList.add('mono');
      var sanHint = el('span', 'cp-rq-hint');
      var setKind = function (k) {
        f.kind = k;
        var x = SANKINDS.filter(function (y) { return y[0] === k; })[0];
        Array.prototype.forEach.call(tseg.children, function (b) { b.classList.toggle('on', b.dataset.kind === k); });
        sanIn.placeholder = x[3];
        sanHint.textContent = tr(x[4]);
      };
      SANKINDS.forEach(function (k) {
        var b = el('button');
        b.type = 'button';
        b.dataset.kind = k[0];
        b.appendChild(icon(k[2], 13));
        b.appendChild(el('span', '', k[1]));
        b.onclick = function () { setKind(k[0]); sanIn.focus(); };
        tseg.appendChild(b);
      });
      bar.appendChild(tseg);
      bar.appendChild(sanIn);
      var addB = cmdButton('Add', 'add', 'small');
      bar.appendChild(addB);
      s2._b.appendChild(bar);
      s2._b.appendChild(sanHint);
      f.sanChips = el('div', 'cp-rq-sanchips');
      s2._b.appendChild(f.sanChips);
      var add = function () {
        var v = sanIn.value.trim();
        if (!v) return;
        if (f.kind === 'dns' || f.kind === 'ip') {
          var now = lines(f.names.value);
          if (now.indexOf(v) < 0) f.names.value = (f.names.value.replace(/\s+$/, '') + (f.names.value.trim() ? '\n' : '') + v);
        } else {
          if ((f.kind === 'email' || f.kind === 'upn') && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) { toast(tr('that is no address of the form name@domain'), 'bad'); return; }
          if (f.kind === 'uri' && !/^[a-z][a-z0-9+.-]*:\S+$/i.test(v)) { toast(tr('a URI starts with its scheme, e.g. https:'), 'bad'); return; }
          var key = f.kind + ':' + v;
          if (f.sans.indexOf(key) < 0) f.sans.push(key);
        }
        sanIn.value = '';
        redraw();
      };
      addB.onclick = add;
      sanIn.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); add(); } });
      setKind('email');
      flow.appendChild(s2);

      /* 3 - its key and subject */
      var s3 = sec('key', 'Its key and subject', 'The kind of key, a password if you want it locked, and what the subject says beside the name.');
      f.key = {value: 'rsa-2048'};
      var keys = el('div', 'cp-rq-keys');
      KEYS.forEach(function (k) {
        var b = el('button', 'cp-rq-keyb' + (k[0] === f.key.value ? ' on' : ''));
        b.type = 'button';
        b.appendChild(data('b', '', k[1]));
        b.appendChild(el('span', '', KEYINFO[k[0]] || ''));
        b.onclick = function () {
          f.key.value = k[0];
          Array.prototype.forEach.call(keys.children, function (c) { c.classList.toggle('on', c === b); });
          redraw();
        };
        keys.appendChild(b);
      });
      s3._b.appendChild(keys);
      var grid = el('div', 'cg-grid3');
      SUBJ.forEach(function (x) {
        var i = inputOf(x[2], x[0] === 'emailAddress' ? 'email' : 'text');
        if (x[0] === 'C') { i.maxLength = 2; i.classList.add('cg-up'); }
        f['s_' + x[0]] = i;
        grid.appendChild(field(x[1], i, ''));
      });
      s3._b.appendChild(grid);
      s3._b.appendChild(el('span', 'cp-rq-hint', 'All of the subject may stay empty: most authorities fill it in themselves.'));
      f.pw = inputOf('none - a plain key', 'password');
      f.pw.autocomplete = 'new-password';
      var pf = field('Lock the key with a password', f.pw, '8 characters at least: the key is then encrypted (PKCS#8). Empty: a plain key.');
      var pwrap = el('div', 'cg-pw');
      pf.insertBefore(pwrap, f.pw);
      pwrap.appendChild(f.pw);
      var eye = el('button', 'cg-eye');
      eye.type = 'button';
      eye.title = 'Show the password';
      eye.appendChild(icon('eye', 15));
      eye.onclick = function () { f.pw.type = f.pw.type === 'password' ? 'text' : 'password'; };
      pwrap.appendChild(eye);
      s3._b.appendChild(pf);
      flow.appendChild(s3);

      /* 4 - what it is for */
      var s4 = sec('shield', 'What it is for', 'Tick what it is used for - asked for in the CSR; the authority decides (usually its template).');
      var pre = el('div', 'cp-rq-presets');
      f.uses = {};
      var tiles = el('div', 'cp-rq-ekus');
      var paint = function () {
        Array.prototype.forEach.call(tiles.children, function (t) { t.classList.toggle('on', t._cb.checked); });
        redraw();
      };
      PRESETS.forEach(function (p) {
        var b = el('button', 'cp-rq-preset');
        b.type = 'button';
        b.appendChild(icon(p[1], 13));
        b.appendChild(el('span', '', p[0]));
        b.onclick = function () { Object.keys(f.uses).forEach(function (k) { f.uses[k].checked = p[2].indexOf(k) >= 0; }); paint(); };
        pre.appendChild(b);
      });
      s4._b.appendChild(pre);
      EKUS.forEach(function (u) {
        var lab = el('label', 'cp-rq-eku');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = u[0] === 'serverAuth';
        cb.onchange = paint;
        f.uses[u[0]] = cb;
        lab._cb = cb;
        lab.appendChild(cb);
        lab.appendChild(icon(u[3], 16, 'cp-rq-ekui'));
        var w = el('div', 'cp-rq-ekuw');
        w.appendChild(el('b', '', u[1]));
        w.appendChild(el('span', '', u[2]));
        lab.appendChild(w);
        var k = el('span', 'cp-rq-ekuk');
        k.innerHTML = iconMarkup('check', 12);
        lab.appendChild(k);
        tiles.appendChild(lab);
      });
      s4._b.appendChild(tiles);
      flow.appendChild(s4);

      /* what it will say */
      var sum = el('div', 'cp-rq-sum');
      flow.appendChild(sum);
      redraw = function () {
        var ns = lines(f.names.value);
        /* the common name: one of the names to pick, or typed */
        clear(f.cnpick);
        ns.slice(0, 12).forEach(function (n, i) {
          var b = el('button', 'cp-rq-cnb' + ((f.cn.value.trim() ? f.cn.value.trim() === n : i === 0) ? ' on' : ''));
          b.type = 'button';
          b.appendChild(data('span', '', n));
          if (i === 0) b.appendChild(el('i', '', 'the first'));
          b.onclick = function () { f.cn.value = i === 0 ? '' : n; redraw(); };
          f.cnpick.appendChild(b);
        });
        clear(f.sanChips);
        f.sans.forEach(function (x, i) {
          var k = x.slice(0, x.indexOf(':')), v = x.slice(x.indexOf(':') + 1);
          var c = el('span', 'cp-rq-san ' + k);
          c.appendChild(data('b', '', k === 'email' ? 'e-mail' : k));
          c.appendChild(data('span', '', v));
          var del = el('button', 'cp-rq-x');
          del.type = 'button';
          del.title = 'Remove';
          del.innerHTML = iconMarkup('close', 12);
          del.onclick = function () { f.sans.splice(i, 1); redraw(); };
          c.appendChild(del);
          f.sanChips.appendChild(c);
        });
        clear(sum);
        var sh = el('div', 'cp-rq-sumh');
        sh.appendChild(icon('eye', 15));
        sh.appendChild(el('b', '', 'What it will say'));
        sum.appendChild(sh);
        var row = function (k, fill) {
          var r = el('div', 'cp-rq-sumr');
          r.appendChild(el('span', 'cp-rq-k', k));
          var v = el('div', 'cp-rq-sumsans');
          fill(v);
          r.appendChild(v);
          sum.appendChild(r);
        };
        var cnv = f.cn.value.trim() || ns[0] || '';
        row('Common name (CN)', function (v) { v.appendChild(cnv ? data('span', 'cg-sum-t', cnv) : el('span', 'cg-sum-t none', 'the first name')); });
        row('SAN (subjectAltName)', function (v) {
          if (!ns.length && !f.sans.length) { v.appendChild(el('span', 'cg-sum-t none', 'no name yet')); return; }
          ns.forEach(function (n) {
            var c = el('span', 'cp-rq-san ' + kindOf(n));
            c.appendChild(data('b', '', kindOf(n)));
            c.appendChild(data('span', '', n));
            v.appendChild(c);
          });
          f.sans.forEach(function (x) {
            var k = x.slice(0, x.indexOf(':'));
            var c = el('span', 'cp-rq-san ' + k);
            c.appendChild(data('b', '', k === 'email' ? 'e-mail' : k));
            c.appendChild(data('span', '', x.slice(x.indexOf(':') + 1)));
            v.appendChild(c);
          });
        });
        row('Used for', function (v) {
          var on = EKUS.filter(function (u) { return f.uses[u[0]] && f.uses[u[0]].checked; });
          if (!on.length) { v.appendChild(el('span', 'cg-sum-t none', 'nothing asked - the authority decides')); return; }
          on.forEach(function (u) { v.appendChild(el('span', 'tag info', u[1])); });
        });
        row('Key', function (v) {
          v.appendChild(data('span', 'cg-sum-t', (KEYS.filter(function (k) { return k[0] === f.key.value; })[0] || [0, '?'])[1]));
          if (f.pw.value) v.appendChild(el('span', 'cg-sum-lock', 'locked with a password'));
        });
      };
      [f.names, f.cn, f.pw].forEach(function (x) { x.addEventListener('input', function () { redraw(); }); });
      paint();
      f.out = el('div', 'cg-out');
      f.out.hidden = true;
      body.appendChild(f.out);
      setTimeout(function () { try { f.names.focus(); } catch (e) { } }, 60);
    }, [{words: 'Close', close: true}, {words: 'Make them', cls: 'primary', icon: 'key', go: function (b) {
      var subject = {};
      SUBJ.forEach(function (x) { var v = f['s_' + x[0]].value.trim(); if (v) subject[x[0]] = x[0] === 'C' ? v.toUpperCase() : v; });
      var eku = Object.keys(f.uses).filter(function (k) { return f.uses[k].checked; });
      var req = {names: lines(f.names.value), sans: f.sans.slice(), cn: f.cn.value.trim(),
        key_type: f.key.value, subject: subject, eku: eku, key_password: f.pw.value};
      if (!req.names.length && !req.sans.length && !req.cn) { toast('a name at least', 'bad'); f.names.focus(); return; }
      if (req.key_password && req.key_password.length < 8) { toast('the password of the key is 8 characters at least', 'bad'); f.pw.focus(); return; }
      busy(b, true);
      o.call(req).then(function (r) {
        f.pw.value = '';
        redraw();
        shown(f.out, r);
        f.out.hidden = false;
        try { f.out.scrollIntoView({block: 'start', behavior: 'smooth'}); } catch (e) { }
        toast('made - take the key now: it is not kept', 'good');
      }).catch(function (e) { toast(String(e.message || e), 'bad'); }).then(function () { busy(b, false); });
    }}], 'large');
  };

  function shown(host, r) {
    clear(host);
    var c = r.csr || {};
    var top = el('div', 'cg-done');
    top.appendChild(icon('check', 18, 'cg-done-ic'));
    var w = el('div', 'cv-head-w');
    w.appendChild(el('b', '', 'Made - the key is shown once'));
    var tags = el('div', 'cv-head-s');
    if (c.subject_dn) tags.appendChild(data('span', 'tag dim', c.subject_dn));
    if (c.key_type) tags.appendChild(data('span', 'tag info', String(c.key_type).toUpperCase() + (c.key_bits ? ' ' + c.key_bits : '')));
    (c.eku || []).forEach(function (e) { tags.appendChild(data('span', 'tag violet', e)); });
    w.appendChild(tags);
    top.appendChild(w);
    host.appendChild(top);
    var two = el('div', 'cg-two');
    [['CSR', 'request', r.csr_pem, (r.filename || 'request') + '.csr', 'Send it to the authority.', 'info'],
     [r.key_encrypted ? 'Private key (locked with your password)' : 'Private key', 'key', r.key_pem,
      (r.filename || 'request') + '.key', 'Keep it on the server only. acme has forgotten it.', 'warn']].forEach(function (x) {
      var card = el('section', 'cv-card cg-pem ' + x[5]);
      var h = el('h4', 'cv-card-h');
      h.appendChild(icon(x[1], 15));
      h.appendChild(el('span', '', x[0]));
      card.appendChild(h);
      var ta = data('textarea', 'cg-mono', x[2]);
      ta.readOnly = true;
      ta.rows = 9;
      card.appendChild(ta);
      var row = el('div', 'btnrow');
      var cp = cmdButton('Copy', 'copy', 'small');
      cp.onclick = function () { copyText(x[2], cp); };
      var dl = cmdButton('Download', 'download', 'small' + (x[1] === 'request' ? ' primary' : ''));
      dl.onclick = function () { save(x[2], x[3]); };
      row.appendChild(cp);
      row.appendChild(dl);
      card.appendChild(row);
      card.appendChild(el('span', 'muted small', x[4]));
      two.appendChild(card);
    });
    host.appendChild(two);
  }
})();
