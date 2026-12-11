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
    request: '<path d="M6 3.5h8l4 4v13H6z"/><path d="M14 3.5v4h4M9 12h6M9 15.5h6"/>'};
  Object.keys(OWN).forEach(function (k) { if (typeof ICONS !== 'undefined' && !ICONS[k]) ICONS[k] = OWN[k]; });
  var KEYS = [['rsa-2048', 'RSA 2048'], ['rsa-3072', 'RSA 3072'], ['rsa-4096', 'RSA 4096'],
    ['ec-256', 'EC P-256'], ['ec-384', 'EC P-384'], ['ed25519', 'Ed25519']];
  var USES = [['serverAuth', 'Web server (TLS server)', 'server'], ['clientAuth', 'Client sign-in (TLS client)', 'person'],
    ['emailProtection', 'E-mail (S/MIME)', 'mail'], ['codeSigning', 'Code signing', 'code']];
  var SUBJ = [['O', 'Organisation (O)', 'Acme s.r.o.'], ['OU', 'Department (OU)', 'IT'],
    ['L', 'City (L)', 'Olomouc'], ['ST', 'Region (ST)', 'Olomoucký kraj'], ['C', 'Country (C)', 'CZ'],
    ['emailAddress', 'E-mail in the subject', 'it@example.com']];

  function data(kind, cls, text) { return noI18n(el(kind, cls, text)); }
  function icon(key, size, cls) {
    var s = el('span', cls || 'cv-ic');
    s.innerHTML = iconMarkup(key, size || 16);
    return s;
  }
  function cardOf(iconKey, title) {
    var c = el('section', 'cv-card cg-card');
    var h = el('h4', 'cv-card-h');
    h.appendChild(icon(iconKey, 15));
    h.appendChild(el('span', '', title));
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

  G.open = function (o) {
    o = o || {};
    var f = {};
    modal('Key and CSR', function (body) {
      body.classList.add('cg');
      var head = el('div', 'cv-head');
      var hi = icon('key', 24, 'cv-head-ic');
      head.appendChild(hi);
      var hw = el('div', 'cv-head-w');
      hw.appendChild(el('h3', 'cv-head-t', 'A private key and its request (CSR)'));
      hw.appendChild(el('span', 'muted small', 'Made here and handed to you - nothing is kept: the key is yours alone. Send the CSR to your authority; the key stays with the server that will use the certificate.'));
      head.appendChild(hw);
      body.appendChild(head);
      var cards = el('div', 'cg-cards');
      /* the names */
      var cn = cardOf('cert', 'Names');
      f.names = el('textarea', 'cg-mono');
      f.names.rows = 3;
      f.names.placeholder = 'www.example.com\nexample.com\n10.0.0.5';
      cn.appendChild(formField('DNS names and addresses', f.names, 'One per line: they go in the SAN. The first is the common name unless you give one below.'));
      f.cn = el('input');
      f.cn.placeholder = 'the first name';
      cn.appendChild(formField('Common name (CN)', f.cn, 'Left empty: the first name. A person\'s name for a certificate of a person.'));
      f.sans = el('textarea', 'cg-mono');
      f.sans.rows = 2;
      f.sans.placeholder = 'email:jan@example.com\nuri:https://example.com/id\nupn:jan@example.com';
      cn.appendChild(formField('Other names in the SAN', f.sans, 'email:, uri: or upn: (a Windows sign-in name), one per line.'));
      cards.appendChild(cn);
      /* the subject */
      var cs = cardOf('person', 'Subject');
      var grid = el('div', 'cg-grid');
      SUBJ.forEach(function (s) {
        var i = el('input');
        i.placeholder = s[2];
        if (s[0] === 'C') { i.maxLength = 2; i.style.textTransform = 'uppercase'; }
        f['s_' + s[0]] = i;
        grid.appendChild(formField(s[1], i, ''));
      });
      cs.appendChild(grid);
      cs.appendChild(el('span', 'muted small', 'All of it may stay empty: most authorities fill in the subject themselves.'));
      cards.appendChild(cs);
      /* the key */
      var ck = cardOf('key', 'Key');
      f.key = selectBox(KEYS, 'rsa-2048');
      ck.appendChild(formField('Type', f.key, 'RSA 2048 is what every device takes; EC P-256 is smaller and as strong as RSA 3072.'));
      f.pw = el('input');
      f.pw.type = 'password';
      f.pw.autocomplete = 'new-password';
      f.pw.placeholder = 'none';
      ck.appendChild(formField('Lock the key with a password', f.pw, 'Optional, 8 characters at least: the key is then encrypted (PKCS#8). Left empty: a plain key.'));
      cards.appendChild(ck);
      /* what it is for */
      var cu = cardOf('shield', 'What it is for');
      var tiles = el('div', 'cg-uses');
      f.uses = {};
      USES.forEach(function (u) {
        var lab = el('label', 'cg-use');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = u[0] === 'serverAuth';
        f.uses[u[0]] = cb;
        lab.appendChild(cb);
        lab.appendChild(icon(u[2], 15));
        lab.appendChild(el('span', '', u[1]));
        tiles.appendChild(lab);
      });
      cu.appendChild(tiles);
      cu.appendChild(el('span', 'muted small', 'Asked for in the CSR; the authority decides what it puts in the certificate (with a template, usually the template).'));
      cards.appendChild(cu);
      body.appendChild(cards);
      f.out = el('div', 'cg-out');
      f.out.hidden = true;
      body.appendChild(f.out);
    }, [{words: 'Close', close: true}, {words: 'Make them', cls: 'primary', icon: 'key', go: function (b) {
      var subject = {};
      SUBJ.forEach(function (s) { var v = f['s_' + s[0]].value.trim(); if (v) subject[s[0]] = v; });
      var eku = Object.keys(f.uses).filter(function (k) { return f.uses[k].checked; });
      var req = {names: lines(f.names.value), sans: lines(f.sans.value), cn: f.cn.value.trim(),
        key_type: f.key.value, subject: subject, eku: eku, key_password: f.pw.value};
      if (!req.names.length && !req.sans.length && !req.cn) { toast('a name at least', 'bad'); f.names.focus(); return; }
      if (req.key_password && req.key_password.length < 8) { toast('the password of the key is 8 characters at least', 'bad'); f.pw.focus(); return; }
      busy(b, true);
      o.call(req).then(function (r) {
        f.pw.value = '';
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
