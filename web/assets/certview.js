/* certview.js - Show a certificate (1.0.23): any certificate, chain, request,
   CRL, key or keystore - dropped as a file or pasted - read by the daemon
   (POST /api/certs/inspect, acmelib/certs/certview.py) and shown in the page's
   largest popup. It changes nothing and keeps nothing; a private key is
   described, never sent back.

   On top the chain as a rail, leaf to root: each certificate a station, the
   link between two said (the signature checked), the root in the system's
   trust store or not, a missing issuer drawn as a gap. Below, the one picked
   in cards over the whole width - identity, validity, key, fingerprints,
   names, usages, extensions, the PEM folded.

   window.ACME_CERTVIEW:
     open({text?, data_b64?, filename?, title?, back?})  the popup (asks first
                                                         when nothing is given)
     inspect({text | data_b64, filename, password})     -> Promise of the answer
     render(host, answer, {pick?})                      the viewer, into host
     csrCard(csr)                                       a CSR's card (Sign a CSR)
   Drawn with core.js (modal, el, noI18n, iconMarkup, copyText, secretBox) and
   acme.css's colours; the data is never translated. */
'use strict';
(function () {
  var CV = window.ACME_CERTVIEW = window.ACME_CERTVIEW || {};

  ICONS.cvroot = '<path d="M12 3l2.5 5 5.5.8-4 3.9.9 5.5L12 15.6 7.1 18.2 8 12.7 4 8.8l5.5-.8z"/>';
  ICONS.cvlink = '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>';
  ICONS.cvgap = '<path d="M4 12h4M16 12h4"/><path d="M10 8l4 8"/>';
  ICONS.cvcsr = '<path d="M6 3.5h8l4 4V20a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 6 20z"/><path d="M14 3.5V8h4"/><path d="M9 13.5l2 2 4-4"/>';
  ICONS.cvcrl = '<path d="M6 3.5h12V20a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 6 20z"/><path d="M9 8h6M9 11.5h6"/><path d="M9.5 15l5 4M14.5 15l-5 4"/>';

  var RDN = {CN: 'Common name', O: 'Organization', OU: 'Organizational unit', C: 'Country',
    ST: 'State or province', L: 'Locality', street: 'Street', postalCode: 'Postal code',
    emailAddress: 'E-mail', serialNumber: 'Serial number of the subject', DC: 'Domain component',
    UID: 'User ID', GN: 'Given name', SN: 'Surname', title: 'Title', initials: 'Initials',
    businessCategory: 'Business category', organizationIdentifier: 'Organization identifier',
    jurisdictionC: 'Jurisdiction (country)', jurisdictionST: 'Jurisdiction (state)',
    jurisdictionL: 'Jurisdiction (locality)', description: 'Description', name: 'Name',
    pseudonym: 'Pseudonym', dnQualifier: 'DN qualifier', generationQualifier: 'Generation'};
  var KU = {digitalSignature: 'digital signature', nonRepudiation: 'non-repudiation',
    keyEncipherment: 'key encipherment', dataEncipherment: 'data encipherment',
    keyAgreement: 'key agreement', keyCertSign: 'signs certificates', cRLSign: 'signs CRLs',
    encipherOnly: 'encipher only', decipherOnly: 'decipher only'};
  var EKU = {serverAuth: 'TLS server', clientAuth: 'TLS client', codeSigning: 'code signing',
    emailProtection: 'e-mail (S/MIME)', timeStamping: 'time stamping', OCSPSigning: 'OCSP signing',
    anyExtendedKeyUsage: 'any purpose', msSmartcardLogin: 'smart card logon',
    ipsecIKE: 'IPsec IKE', ipsecEndSystem: 'IPsec end system', ipsecTunnel: 'IPsec tunnel',
    ipsecUser: 'IPsec user', msEFS: 'encrypting file system', msDocumentSigning: 'document signing',
    documentSigning: 'document signing', pkInitKDC: 'Kerberos KDC', sshClient: 'SSH client',
    sshServer: 'SSH server'};
  var EXT = {subjectAltName: 'Alternative names', issuerAltName: 'Alternative names of the issuer',
    keyUsage: 'Key usage', extendedKeyUsage: 'Extended key usage', basicConstraints: 'Basic constraints',
    nameConstraints: 'Name constraints', certificatePolicies: 'Certificate policies',
    crlDistributionPoints: 'CRL distribution points', freshestCRL: 'Delta CRLs',
    authorityInfoAccess: 'Authority information access', subjectInfoAccess: 'Subject information access',
    subjectKeyIdentifier: 'Subject key identifier', authorityKeyIdentifier: 'Authority key identifier',
    ct_precert_scts: 'Certificate Transparency (SCTs)', ct_precert_poison: 'Precertificate (CT poison)',
    tlsfeature: 'TLS feature (must-staple)', inhibitAnyPolicy: 'Inhibit any policy',
    policyConstraints: 'Policy constraints', policyMappings: 'Policy mappings',
    ocspNoCheck: 'OCSP no check', msCertificateTemplate: 'Certificate template (Microsoft)',
    msCertificateTemplateName: 'Certificate template name (Microsoft)', msCAVersion: 'CA version (Microsoft)',
    netscapeComment: 'Comment (Netscape)', netscapeCertType: 'Certificate type (Netscape)',
    qcStatements: 'Qualified certificate statements', privateKeyUsagePeriod: 'Private key usage period'};
  var ROLE = {leaf: ['end entity', 'info', 'cert'], intermediate: ['intermediate CA', 'violet', 'ca'],
    root: ['root CA', 'violet', 'cvroot'], 'self-signed': ['self-signed', 'warn', 'cert']};
  var FORMAT = {pem: 'PEM', der: 'DER', pkcs7: 'PKCS#7', pkcs12: 'PKCS#12', jks: 'JKS',
    jceks: 'JCEKS', zip: 'ZIP', csr: 'CSR (DER)', crl: 'CRL (DER)', pkcs8: 'PKCS#8',
    pkcs1: 'PKCS#1', sec1: 'SEC1', spki: 'public key (DER)', base64: 'base64'};

  /* ---- small pieces ------------------------------------------------------- */
  function data(kind, cls, text) { return noI18n(el(kind, cls, text)); }
  function icon(key, size, cls) {
    var s = el('span', cls || 'cv-ic');
    s.innerHTML = iconMarkup(key, size || 16);
    return s;
  }
  function tag(words, tone, cls) { return el('span', 'tag ' + (tone || 'dim') + (cls ? ' ' + cls : ''), words); }
  function dtag(text, tone) { return noI18n(tag(text, tone)); }
  function arr(v) { return Array.isArray(v) ? v : (v === undefined || v === null || v === '' ? [] : [v]); }
  function call(body) {
    var capi = CV.capi || (window.ACME_CERTS && window.ACME_CERTS.api);
    return capi ? capi('certs/inspect', body, 120) : api('certs/inspect', body, 120);
  }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function when(ts) {
    if (!ts) return '–';
    var d = new Date(ts * 1000);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }
  function utc(ts) { return ts ? new Date(ts * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : ''; }
  function nowS() { return Date.now() / 1000; }
  function daysLeft(ts) { return ts ? Math.floor((ts - nowS()) / 86400) : null; }
  function daysTone(d) { return d === null ? 'dim' : (d < 7 ? 'crit' : (d < 21 ? 'warn' : 'ok')); }
  function daysWords(d) {
    if (d === null) return '–';
    if (d < 0) return 'expired ' + (-d === 1 ? 'a day ago' : (-d) + ' days ago');
    if (d === 0) return 'ends today';
    if (d === 1) return '1 day left';
    return d + ' days left';
  }
  function daysTag(ts, from) {
    if (from && from > nowS()) return tag('not valid yet', 'warn');
    var d = daysLeft(ts);
    return el('span', 'tag ' + daysTone(d), daysWords(d));
  }
  function colons(hex) { return String(hex || '').replace(/(..)(?!$)/g, '$1:'); }
  function keyLine(k) {
    if (!k) return '–';
    /* "bits" in the page's language (1.0.79): the line is a value, not read by the translation */
    var bits = function (n) {
      var w = n + ' bits';
      try { w = (typeof i18nText === 'function' && i18nText(w)) || w; } catch (e) { }
      return w;
    };
    if (k.algo === 'EC') return 'EC ' + (k.curve || '') + (k.bits ? ' (' + bits(k.bits) + ')' : '');
    if (k.algo === 'RSA' || k.algo === 'RSA-PSS' || k.algo === 'DSA') return k.algo + ' ' + bits(k.bits);
    return k.algo || k.type || '?';
  }
  function copyBtn(text, words) {
    var b = el('button', 'btn small cv-copy');
    b.type = 'button';
    b.innerHTML = iconMarkup('copy', 13);
    b.title = 'Copy';
    b.setAttribute('aria-label', 'Copy');
    b.onclick = function (e) { e.stopPropagation(); copyText(text, b, words || 'copied'); };
    return b;
  }
  function saveFile(name, text, mime) {
    var a = document.createElement('a');
    var url = URL.createObjectURL(new Blob([text], {type: mime || 'application/x-pem-file'}));
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 1000);
  }
  function fileName(t) {
    var base = String(t.cn || t.issuer_cn || t.kind || 'certificate').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'certificate';
    return base + ({csr: '.csr', crl: '.crl'}[t.kind] || '.crt');
  }

  /* A card of the detail: a heading with its icon, then rows. */
  function card(title, ic, cls) {
    var c = el('section', 'cv-card' + (cls ? ' ' + cls : ''));
    var h = el('h4', 'cv-card-h');
    h.appendChild(icon(ic || 'info', 15));
    h.appendChild(el('span', '', title));
    c.appendChild(h);
    return c;
  }
  /* rows: [label, value (text = data, or a node), {copy, words}] */
  function rows(list) {
    var dl = el('dl', 'cv-rows');
    list.forEach(function (r) {
      if (!r) return;
      var dt = el('dt', '', r[0]);
      var dd = el('dd', '');
      var v = r[1];
      if (v === null || v === undefined || v === '') dd.appendChild(el('span', 'muted', '–'));
      else if (typeof v === 'object' && v.nodeType) dd.appendChild(v);
      else dd.appendChild(data('span', r[2] && r[2].mono ? 'mono cv-val' : 'cv-val', String(v)));
      if (r[2] && r[2].copy && v) dd.appendChild(copyBtn(typeof v === 'string' ? v : r[2].copy));
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    return dl;
  }
  function chips(list, cls) {
    var box = el('div', 'cv-chips');
    list.forEach(function (x) { box.appendChild(x.nodeType ? x : data('span', 'cv-chip ' + (cls || ''), String(x))); });
    return box;
  }
  function wordChip(words, code, cls) {
    var c = el('span', 'cv-chip ' + (cls || ''));
    c.appendChild(el('span', '', words));
    if (code && code !== words) c.appendChild(data('code', 'cv-chip-c', code));
    return c;
  }
  function nameChips(names) {
    return chips(names.map(function (n) {
      var k = String(n[0]);
      var c = el('span', 'cv-chip name k-' + k.toLowerCase());
      c.appendChild(data('i', 'cv-chip-k', k === 'DNS' ? (/^\*\./.test(n[1]) ? 'wildcard' : 'DNS') : k));
      c.appendChild(data('span', '', n[1]));
      if (k === 'DNS' && /^\*\./.test(n[1])) c.classList.add('wild');
      return c;
    }));
  }
  function linkList(urls) {
    var box = el('div', 'cv-urls');
    arr(urls).forEach(function (u) {
      var row = el('div', 'cv-url');
      if (/^https?:\/\//i.test(u)) {
        var a = data('a', 'mono', u);
        a.href = u;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        row.appendChild(a);
      } else row.appendChild(data('span', 'mono', u));
      box.appendChild(row);
    });
    return box;
  }
  function rdnTable(pairs) {
    var t = el('table', 'cv-rdn');
    var b = el('tbody');
    arr(pairs).forEach(function (p) {
      var tr = el('tr');
      var k = el('td', 'cv-rdn-k');
      k.appendChild(el('span', '', RDN[p[0]] || p[0]));
      if (RDN[p[0]]) k.appendChild(data('code', 'cv-rdn-s', p[0]));
      tr.appendChild(k);
      tr.appendChild(data('td', 'cv-rdn-v', p[1]));
      b.appendChild(tr);
    });
    t.appendChild(b);
    return t;
  }

  /* ---- the extensions ------------------------------------------------------ */
  function extValue(e) {
    var v = e.value;
    switch (e.kind) {
      case 'names': return nameChips(arr(v));
      case 'list':
        if (e.name === 'keyUsage') return chips(arr(v).map(function (x) { return wordChip(KU[x] || x, x); }));
        return chips(arr(v).map(function (x) { return x === 'status_request' ? wordChip('OCSP must-staple', x, 'warn') : data('span', 'cv-chip', x); }));
      case 'eku': return chips(arr(v).map(function (x) { return wordChip(EKU[x.name] || x.name, x.name === x.oid ? x.oid : x.name); }));
      case 'basic': {
        var b = el('div', 'cv-chips');
        b.appendChild(v && v.ca ? tag('a CA: may sign certificates', 'violet') : tag('not a CA', 'dim'));
        if (v && v.path_len !== null && v.path_len !== undefined) b.appendChild(el('span', 'cv-chip', 'path length ' + v.path_len));
        return b;
      }
      case 'constraints': {
        var box = el('div', 'cv-sub');
        ['permitted', 'excluded'].forEach(function (k) {
          if (!arr(v && v[k]).length) return;
          box.appendChild(el('div', 'small muted', k === 'permitted' ? 'Only under' : 'Never under'));
          box.appendChild(chips(arr(v[k]), k === 'excluded' ? 'bad' : 'ok'));
        });
        return box;
      }
      case 'policies': {
        var pb = el('div', 'cv-sub');
        arr(v).forEach(function (p) {
          var r = el('div', 'cv-pol');
          if (p.name) r.appendChild(tag(p.name, /\(EV\)/.test(p.name) ? 'ok' : 'info'));
          r.appendChild(data('code', 'cv-oid', p.oid));
          arr(p.cps).forEach(function (u) { r.appendChild(linkList([u])); });
          if (p.notice) r.appendChild(data('div', 'small muted', p.notice));
          pb.appendChild(r);
        });
        return pb;
      }
      case 'urls': return linkList(arr(v && v.urls).concat(arr(v && v.other)));
      case 'aia': {
        var ab = el('div', 'cv-sub');
        if (arr(v.ocsp).length) { ab.appendChild(el('div', 'small muted', 'OCSP')); ab.appendChild(linkList(v.ocsp)); }
        if (arr(v.ca_issuers).length) { ab.appendChild(el('div', 'small muted', 'The issuer’s certificate')); ab.appendChild(linkList(v.ca_issuers)); }
        if (arr(v.other).length) ab.appendChild(linkList(v.other));
        return ab;
      }
      case 'hex': return data('span', 'mono cv-hex', colons(v));
      case 'aki': {
        var kb = el('div', 'cv-sub');
        if (v.key_id) kb.appendChild(data('span', 'mono cv-hex', colons(v.key_id)));
        if (arr(v.issuer).length) kb.appendChild(nameChips(v.issuer));
        if (v.serial) kb.appendChild(data('span', 'mono small', 'serial ' + v.serial));
        return kb;
      }
      case 'scts': {
        var sb = el('div', 'cv-sub');
        sb.appendChild(el('div', 'small', arr(v).length + ' SCT(s): logged in Certificate Transparency'));
        arr(v).forEach(function (s) {
          var r = el('div', 'cv-sct');
          r.appendChild(data('span', 'mono cv-hex', s.log_id));
          r.appendChild(data('span', 'small muted', when(s.ts) + (s.sig ? ' · ' + s.sig : '')));
          sb.appendChild(r);
        });
        return sb;
      }
      case 'flag': return el('span', 'cv-chip', v === 'precertificate' ? 'a precertificate: not to be used' : 'the OCSP responder’s own certificate is not checked');
      case 'number': return data('span', '', String(v));
      case 'text': return data('span', '', String(v));
      case 'template': return data('span', 'mono', v.oid + (v.major !== null ? ' v' + v.major + (v.minor !== null ? '.' + v.minor : '') : ''));
      default: {
        var ob = el('div', 'cv-sub');
        ob.appendChild(el('div', 'small muted', e.unreadable ? 'could not be read: the bytes as they are' : 'not known here: the bytes as they are'));
        ob.appendChild(data('div', 'mono cv-hex cv-raw', colons(e.hex || '') + (e.length > 1024 ? ' …' : '')));
        return ob;
      }
    }
  }
  function extensionsCard(list, title) {
    var c = card(title || 'Extensions', 'list', 'cv-wide');
    if (!arr(list).length) { c.appendChild(el('p', 'muted small', 'None.')); return c; }
    var t = el('div', 'cv-exts');
    arr(list).forEach(function (e) {
      var r = el('div', 'cv-ext' + (e.critical ? ' crit' : ''));
      var h = el('div', 'cv-ext-h');
      h.appendChild(el('b', '', EXT[e.name] || (e.name === e.oid ? 'Unknown extension' : e.name)));
      h.appendChild(data('code', 'cv-oid', e.oid));
      if (e.critical) h.appendChild(tag('critical', 'warn'));
      r.appendChild(h);
      r.appendChild(extValue(e));
      t.appendChild(r);
    });
    c.appendChild(t);
    return c;
  }

  /* ---- the validity, as a bar ----------------------------------------------- */
  function lifeBar(from, to) {
    var box = el('div', 'cv-life');
    var total = Math.max(1, to - from), done = Math.min(1, Math.max(0, (nowS() - from) / total));
    var d = daysLeft(to);
    var bar = el('div', 'cv-life-bar ' + (nowS() < from ? 'warn' : daysTone(d)));
    var fill = el('div', 'cv-life-fill');
    fill.style.width = (done * 100).toFixed(1) + '%';
    bar.appendChild(fill);
    var mark = el('div', 'cv-life-now');
    mark.style.left = (done * 100).toFixed(1) + '%';
    bar.appendChild(mark);
    box.appendChild(bar);
    var ends = el('div', 'cv-life-ends');
    ends.appendChild(data('span', 'mono small', when(from)));
    ends.appendChild(el('span', 'small muted', Math.round(total / 86400) + ' days in all'));
    ends.appendChild(data('span', 'mono small', when(to)));
    box.appendChild(ends);
    return box;
  }

  /* ---- the detail of one thing ---------------------------------------------- */
  function certDetail(t, ans, go) {
    var wrap = el('div', 'cv-detail');
    var role = ROLE[t.role] || ROLE.leaf;
    var head = el('div', 'cv-head');
    head.appendChild(icon(role[2], 26, 'cv-head-ic'));
    var hw = el('div', 'cv-head-w');
    var h3 = el('h3', 'cv-head-t');
    h3.appendChild(data('span', '', t.cn || t.subject_dn || '(no name)'));
    hw.appendChild(h3);
    var sub = el('div', 'cv-head-s');
    sub.appendChild(tag(role[0], role[1]));
    if (t.origin === 'store') sub.appendChild(tag('from this server’s trust store - not in what you gave', 'ok'));
    sub.appendChild(daysTag(t.not_after, t.not_before));
    arr(t.aliases).forEach(function (a) { sub.appendChild(dtag(a, 'dim')); });
    if (arr(t.keys).length) sub.appendChild(tag('its private key is in the file', 'ok'));
    if (t.must_staple) sub.appendChild(tag('must-staple', 'warn'));
    hw.appendChild(sub);
    head.appendChild(hw);
    wrap.appendChild(head);

    var grid = el('div', 'cv-cards');
    var id = card('Who it is', 'person');
    id.appendChild(rdnTable(t.subject));
    id.appendChild(rows([['Distinguished name', t.subject_dn, {copy: true, mono: true}]]));
    grid.appendChild(id);

    var iss = card('Issued by', 'ca');
    iss.appendChild(rdnTable(t.issuer));
    var link = linkOf(ans, t.id);
    var parent = link ? thing(ans, link.parent) : null;
    if (t.self_signed) iss.appendChild(el('p', 'cv-note', 'Self-signed: it is its own issuer.'));
    else if (parent) {
      var lb = el('div', 'cv-linkline ' + (link.ok ? 'ok' : (link.ok === false ? 'bad' : '')));
      lb.appendChild(icon(link.ok ? 'check' : (link.ok === false ? 'close' : 'info'), 14));
      lb.appendChild(el('span', '', link.ok ? 'Signature checked: signed with the key of' : (link.ok === false ? 'The signature does not fit the key of' : 'Not checked:')));
      var pb = data('button', 'cv-jump', parent.cn || parent.subject_dn);
      pb.type = 'button';
      pb.onclick = function () { go(parent.id); };
      lb.appendChild(pb);
      if (link.ok === false && link.words) lb.appendChild(data('span', 'small', '(' + link.words + ')'));
      iss.appendChild(lb);
    } else iss.appendChild(el('p', 'cv-note warn', 'The issuer of this certificate is not in what you gave.'));
    grid.appendChild(iss);

    var val = card('Valid', 'clock');
    val.appendChild(lifeBar(t.not_before, t.not_after));
    val.appendChild(rows([['From', when(t.not_before) + '  (' + utc(t.not_before) + ')'], ['Until', when(t.not_after) + '  (' + utc(t.not_after) + ')']]));
    grid.appendChild(val);

    var key = card('Key and signature', 'key');
    var keyRows = [['Public key', keyLine(t.key)]];
    if (t.key && t.key.exponent) keyRows.push(['Exponent', String(t.key.exponent)]);
    keyRows.push(['SHA-256 of the public key', t.key && t.key.spki_sha256, {copy: true, mono: true}]);
    keyRows.push(['Signature algorithm', t.sig_alg]);
    keyRows.push(['Serial number', colons(t.serial), {copy: t.serial, mono: true}]);
    keyRows.push(['… in decimal', t.serial_dec, {mono: true}]);
    keyRows.push(['Version', 'v' + t.version]);
    key.appendChild(rows(keyRows));
    arr(t.keys).forEach(function (kid) {
      var k = thing(ans, kid);
      if (!k) return;
      var kl = el('div', 'cv-linkline ok');
      kl.appendChild(icon('key', 14));
      kl.appendChild(el('span', '', 'Its private key is in the file:'));
      var kb = data('button', 'cv-jump', keyLine(k.key) + (k.alias ? ' · ' + k.alias : ''));
      kb.type = 'button';
      kb.onclick = function () { go(k.id); };
      kl.appendChild(kb);
      key.appendChild(kl);
    });
    grid.appendChild(key);

    var fp = card('Fingerprints', 'shield');
    fp.appendChild(rows([['SHA-256', colons(t.sha256), {copy: t.sha256, mono: true}], ['SHA-1', colons(t.sha1), {copy: t.sha1, mono: true}],
                         t.ski ? ['Key identifier (SKI)', colons(t.ski), {copy: t.ski, mono: true}] : null,
                         t.aki ? ['Issuer’s key (AKI)', colons(t.aki), {copy: t.aki, mono: true}] : null]));
    grid.appendChild(fp);

    if (arr(t.names).length) {
      var nm = card('Names', 'globe');
      nm.appendChild(el('p', 'small muted', arr(t.names).length + ' name(s) it is valid for'));
      nm.appendChild(nameChips(t.names));
      grid.appendChild(nm);
    }
    var use = card('What it may be used for', 'check');
    var ur = [];
    ur.push(['Key usage', arr(t.key_usage).length ? chips(t.key_usage.map(function (x) { return wordChip(KU[x] || x, x); })) : null]);
    ur.push(['Extended key usage', arr(t.eku).length ? chips(t.eku.map(function (x) { return wordChip(EKU[x] || x, x); })) : null]);
    var bc = el('div', 'cv-chips');
    bc.appendChild(t.is_ca ? tag('a CA: may sign certificates', 'violet') : tag('not a CA', 'dim'));
    if (t.path_len !== null && t.path_len !== undefined) bc.appendChild(el('span', 'cv-chip', 'path length ' + t.path_len));
    ur.push(['Basic constraints', bc]);
    use.appendChild(rows(ur));
    grid.appendChild(use);

    if (arr(t.ocsp).length || arr(t.crl).length || arr(t.ca_issuers).length) {
      var wh = card('Where it is checked', 'net');
      var wr = [];
      if (arr(t.ocsp).length) wr.push(['OCSP', linkList(t.ocsp)]);
      if (arr(t.crl).length) wr.push(['CRL', linkList(t.crl)]);
      if (arr(t.ca_issuers).length) wr.push(['The issuer’s certificate', linkList(t.ca_issuers)]);
      wh.appendChild(rows(wr));
      grid.appendChild(wh);
    }
    wrap.appendChild(grid);
    wrap.appendChild(extensionsCard(t.extensions));
    wrap.appendChild(pemCard(t, 'The certificate (PEM)'));
    return wrap;
  }
  function pemCard(t, title) {
    var c = card(title, 'lock', 'cv-wide cv-pemcard');
    var btns = el('div', 'btnrow cv-pem-b');
    var cp = cmdButton('Copy', 'copy', 'small');
    cp.onclick = function () { copyText(t.pem, cp, 'the PEM was copied'); };
    btns.appendChild(cp);
    var dl = cmdButton('Download', 'download', 'small');
    dl.onclick = function () { saveFile(fileName(t), t.pem); };
    btns.appendChild(dl);
    c.querySelector('.cv-card-h').appendChild(btns);
    var d = el('details', 'cv-pem');
    var s = el('summary', '');
    s.appendChild(el('span', '', 'Show the PEM'));
    s.appendChild(data('span', 'small muted', ' · ' + (t.size || 0) + ' B DER'));
    d.appendChild(s);
    d.appendChild(data('pre', 'mono cv-pem-t', t.pem || ''));
    c.appendChild(d);
    return c;
  }
  function csrDetail(t, ans, go) {
    var wrap = el('div', 'cv-detail');
    var head = el('div', 'cv-head');
    head.appendChild(icon('cvcsr', 26, 'cv-head-ic'));
    var hw = el('div', 'cv-head-w');
    hw.appendChild(data('h3', 'cv-head-t', t.cn || t.subject_dn || '(no subject)'));
    var sub = el('div', 'cv-head-s');
    sub.appendChild(tag('certificate request (CSR)', 'info'));
    sub.appendChild(t.signature_ok === null ? tag('not checked', 'dim') : (t.signature_ok ? tag('signed by its own key ✓', 'ok') : tag('its signature does not fit its key ✗', 'crit')));
    hw.appendChild(sub);
    head.appendChild(hw);
    wrap.appendChild(head);
    var grid = el('div', 'cv-cards');
    grid.appendChild(csrCard(t, ans, go));
    wrap.appendChild(grid);
    wrap.appendChild(extensionsCard(t.extensions, 'Extensions it asks for'));
    wrap.appendChild(pemCard(t, 'The request (PEM)'));
    return wrap;
  }
  /** A CSR's card: its subject, names, key, signature. */
  function csrCard(t, ans, go) {
    var c = el('div', 'cv-csrcards');
    var id = card('Who it is for', 'person');
    if (arr(t.subject).length) id.appendChild(rdnTable(t.subject));
    else id.appendChild(el('p', 'muted small', 'An empty subject: only the names below.'));
    c.appendChild(id);
    var nm = card('Names', 'globe');
    if (arr(t.names).length) nm.appendChild(nameChips(t.names));
    else nm.appendChild(el('p', 'cv-note warn', 'No alternative names: only the common name.'));
    c.appendChild(nm);
    var k = card('Key and signature', 'key');
    var r = [['Public key', keyLine(t.key)], ['SHA-256 of the public key', t.key && t.key.spki_sha256, {copy: true, mono: true}],
             ['Signature algorithm', t.sig_alg],
             ['Signature', t.signature_ok === null ? tag('not checked', 'dim') : (t.signature_ok ? tag('right: signed by its own key', 'ok') : tag('wrong: not signed by its key', 'crit'))],
             ['Challenge password', t.challenge_password ? tag('there is one (not shown)', 'warn') : el('span', 'muted', 'none')]];
    if (arr(t.eku).length) r.push(['Extended key usage', chips(t.eku.map(function (x) { return wordChip(EKU[x] || x, x); }))]);
    if (arr(t.key_usage).length) r.push(['Key usage', chips(t.key_usage.map(function (x) { return wordChip(KU[x] || x, x); }))]);
    if (t.must_staple) r.push(['TLS feature', tag('OCSP must-staple', 'warn')]);
    arr(t.attributes).forEach(function (a) { r.push([a.name, a.value || '–']); });
    k.appendChild(rows(r));
    if (ans && arr(t.matches).length && go) {
      var m = thing(ans, t.matches[0]);
      var ml = el('div', 'cv-linkline ok');
      ml.appendChild(icon('cert', 14));
      ml.appendChild(el('span', '', 'A certificate with this key is in the file:'));
      var mb = data('button', 'cv-jump', m.cn || m.subject_dn);
      mb.type = 'button';
      mb.onclick = function () { go(m.id); };
      ml.appendChild(mb);
      k.appendChild(ml);
    }
    c.appendChild(k);
    return c;
  }
  function crlDetail(t, ans, go) {
    var wrap = el('div', 'cv-detail');
    var head = el('div', 'cv-head');
    head.appendChild(icon('cvcrl', 26, 'cv-head-ic'));
    var hw = el('div', 'cv-head-w');
    hw.appendChild(data('h3', 'cv-head-t', t.issuer_cn || t.issuer_dn));
    var sub = el('div', 'cv-head-s');
    sub.appendChild(tag('revocation list (CRL)', 'info'));
    if (t.next_update) sub.appendChild(t.next_update < nowS() ? tag('out of date', 'crit') : tag('current', 'ok'));
    if (t.signature_ok === true) sub.appendChild(tag('signed by its issuer ✓', 'ok'));
    if (t.signature_ok === false) sub.appendChild(tag('its signature does not fit its issuer ✗', 'crit'));
    hw.appendChild(sub);
    head.appendChild(hw);
    wrap.appendChild(head);
    var grid = el('div', 'cv-cards');
    var a = card('Issued by', 'ca');
    a.appendChild(rdnTable(t.issuer));
    if (t.issuer_id && go) {
      var b = data('button', 'cv-jump', (thing(ans, t.issuer_id) || {}).cn || t.issuer_dn);
      b.type = 'button';
      b.onclick = function () { go(t.issuer_id); };
      var ln = el('div', 'cv-linkline');
      ln.appendChild(el('span', '', 'Its issuer is in the file:'));
      ln.appendChild(b);
      a.appendChild(ln);
    }
    grid.appendChild(a);
    var u = card('Updates', 'clock');
    u.appendChild(rows([['This update', when(t.this_update)], ['Next update', t.next_update ? when(t.next_update) : null],
                        ['CRL number', t.number, {mono: true}], ['Signature algorithm', t.sig_alg],
                        ['Issuer’s key (AKI)', t.aki ? colons(t.aki) : null, {mono: true}],
                        ['Revoked certificates', String(t.count)]]));
    grid.appendChild(u);
    var rv = card('Revoked', 'ban', 'cv-wide');
    if (!t.count) rv.appendChild(el('p', 'muted small', 'Nothing is revoked.'));
    else {
      if (t.count > arr(t.revoked).length) rv.appendChild(el('p', 'small muted', 'The first ' + arr(t.revoked).length + ' of ' + t.count));
      var tb = el('table', 'plain tight cv-revoked');
      var hd = el('tr');
      ['Serial number', 'Revoked', 'Reason'].forEach(function (w) { hd.appendChild(el('th', '', w)); });
      var th = el('thead');
      th.appendChild(hd);
      tb.appendChild(th);
      var bd = el('tbody');
      arr(t.revoked).forEach(function (x) {
        var tr = el('tr');
        tr.appendChild(data('td', 'mono', x.serial));
        tr.appendChild(data('td', 'mono', when(x.at)));
        tr.appendChild(data('td', '', x.reason));
        bd.appendChild(tr);
      });
      tb.appendChild(bd);
      rv.appendChild(tb);
    }
    wrap.appendChild(grid);
    wrap.appendChild(rv);
    wrap.appendChild(pemCard(t, 'The CRL (PEM)'));
    return wrap;
  }
  function keyDetail(t, ans, go) {
    var wrap = el('div', 'cv-detail');
    var head = el('div', 'cv-head');
    head.appendChild(icon('key', 26, 'cv-head-ic'));
    var hw = el('div', 'cv-head-w');
    hw.appendChild(el('h3', 'cv-head-t', t.kind === 'pubkey' ? 'A public key' : 'A private key'));
    var sub = el('div', 'cv-head-s');
    if (t.key) sub.appendChild(dtag(keyLine(t.key), 'info'));
    if (t.alias) sub.appendChild(dtag(t.alias, 'dim'));
    if (t.encrypted) sub.appendChild(tag('was encrypted', 'ok'));
    else if (t.kind === 'key') sub.appendChild(tag('not encrypted', 'warn'));
    if (t.locked) sub.appendChild(tag(t.locked === 'wrong' ? 'the password is wrong' : 'locked: give its password', 'crit'));
    hw.appendChild(sub);
    head.appendChild(hw);
    wrap.appendChild(head);
    var grid = el('div', 'cv-cards');
    var c = card(t.kind === 'pubkey' ? 'The public key' : 'The private key', 'key');
    var r = [['Key', t.key ? keyLine(t.key) : (t.locked ? el('span', 'muted', 'cannot be read without its password') : (t.error || null))]];
    if (t.kind === 'key') {
      r.push(['Format', t.format]);
      r.push(['Encrypted with', t.cipher || (t.encrypted ? null : el('span', 'muted', 'nothing'))]);
    }
    r.push(['SHA-256 of the public key', t.pub_sha256 || null, {copy: true, mono: true}]);
    c.appendChild(rows(r));
    if (t.kind === 'key') c.appendChild(el('p', 'cv-note', 'The key itself is never shown and never leaves the server: only what it is.'));
    grid.appendChild(c);
    var m = card('Belongs to', 'cert');
    if (arr(t.matches).length) {
      arr(t.matches).forEach(function (id) {
        var x = thing(ans, id);
        var ln = el('div', 'cv-linkline ok');
        ln.appendChild(icon('check', 14));
        ln.appendChild(el('span', '', 'It fits the certificate'));
        var b = data('button', 'cv-jump', x.cn || x.subject_dn);
        b.type = 'button';
        b.onclick = function () { go(x.id); };
        ln.appendChild(b);
        m.appendChild(ln);
      });
    } else if (t.pub_sha256) m.appendChild(el('p', 'cv-note warn', 'No certificate in what you gave has this key.'));
    else m.appendChild(el('p', 'muted small', 'Which certificate it fits can be told once it is read.'));
    grid.appendChild(m);
    wrap.appendChild(grid);
    return wrap;
  }

  /* ---- the answer as a whole -------------------------------------------------- */
  function thing(ans, id) {
    for (var i = 0; i < ans.things.length; i++) if (ans.things[i].id === id) return ans.things[i];
    return null;
  }
  function linkOf(ans, childId) {
    for (var i = 0; i < arr(ans.chains).length; i++) {
      var ls = arr(ans.chains[i].links);
      for (var j = 0; j < ls.length; j++) if (ls[j].child === childId) return ls[j];
    }
    return null;
  }
  function counts(ans) {
    var n = {cert: 0, csr: 0, crl: 0, key: 0, pubkey: 0};
    ans.things.forEach(function (t) { if (t.origin !== 'store') n[t.kind] += 1; });
    var out = [];
    if (n.cert) out.push(n.cert === 1 ? '1 certificate' : n.cert + ' certificates');
    if (n.key) out.push(n.key === 1 ? '1 private key' : n.key + ' private keys');
    if (n.csr) out.push(n.csr === 1 ? '1 request' : n.csr + ' requests');
    if (n.crl) out.push(n.crl === 1 ? '1 CRL' : n.crl + ' CRLs');
    if (n.pubkey) out.push(n.pubkey === 1 ? '1 public key' : n.pubkey + ' public keys');
    return out;
  }
  function summary(ans) {
    var box = el('div', 'cv-sum');
    var top = el('div', 'cv-sum-t');
    top.appendChild(dtag(FORMAT[ans.format] || String(ans.format || '?').toUpperCase(), 'info'));
    if (ans.filename) top.appendChild(data('b', 'cv-file', ans.filename));
    top.appendChild(data('span', 'muted small', ans.size + ' B'));
    counts(ans).forEach(function (w) { top.appendChild(el('span', 'cv-count', w)); });
    box.appendChild(top);
    var c = ans.container || {};
    var facts = [];
    if (c.type === 'pkcs12') {
      if (c.mac) facts.push(['MAC', c.mac]);
      if (c.cert_encryption) facts.push(['Certificates encrypted with', c.cert_encryption]);
      if (c.key_encryption) facts.push(['Keys encrypted with', c.key_encryption]);
      if (c.legacy) facts.push(['', tag('legacy encryption (RC2/3DES): read with openssl -legacy', 'warn')]);
    } else if (c.type === 'jks' || c.type === 'jceks') {
      facts.push(['Keystore', c.type.toUpperCase() + ' v' + c.version]);
      facts.push(['Entries', String(c.count)]);
      facts.push(['Integrity', c.integrity === true ? tag('checked with the password ✓', 'ok')
                  : (c.integrity === false ? tag('does not pass: wrong password or changed', 'crit') : tag('not checked: no password given', 'warn'))]);
    } else if (c.type === 'pkcs7') {
      facts.push(['PKCS#7', el('span', '', c.certs + ' certificate(s), ' + c.crls + ' CRL(s), ' + c.signers + ' signer(s)')]);
    }
    if (facts.length) {
      var f = el('div', 'cv-sum-f');
      facts.forEach(function (p) {
        var it = el('span', 'cv-fact');
        if (p[0]) it.appendChild(el('span', 'muted', p[0]));
        it.appendChild(typeof p[1] === 'string' ? data('span', 'mono', p[1]) : p[1]);
        f.appendChild(it);
      });
      box.appendChild(f);
    }
    arr(ans.notes).forEach(function (n) { box.appendChild(data('div', 'cv-noteline', n)); });
    return box;
  }
  function chainWords(ch, ans) {
    var top = ch.top || {};
    var bad = arr(ch.links).some(function (l) { return l.ok === false; });
    if (bad) return tag('a signature in the chain does not fit', 'crit');
    if (top.missing) return tag('incomplete: the issuer of the last one is not here', 'warn');
    if (top.in_store) return tag('ends in a root this server trusts', 'ok');
    if (top.self_signed) return tag('ends in a root this server does not trust', 'warn');
    return null;
  }
  function station(t, ans, pick) {
    var role = ROLE[t.role] || ROLE.leaf;
    var st = el('button', 'cv-station r-' + (t.kind === 'cert' ? t.role : t.kind) + (t.origin === 'store' ? ' store' : ''));
    st.type = 'button';
    st.setAttribute('role', 'tab');
    st.dataset.id = t.id;
    var top = el('span', 'cv-station-t');
    var ic = {csr: 'cvcsr', crl: 'cvcrl', key: 'key', pubkey: 'key'}[t.kind] || role[2];
    top.appendChild(icon(ic, 15, 'cv-station-ic'));
    var title = t.kind === 'cert' || t.kind === 'csr' ? (t.cn || t.subject_dn || '?') : (t.kind === 'crl' ? (t.issuer_cn || t.issuer_dn) : (t.key ? keyLine(t.key) : (t.alias || '')));
    top.appendChild(title ? data('b', '', title) : el('b', '', t.kind === 'pubkey' ? 'A public key' : 'A private key'));
    st.appendChild(top);
    var sub = el('span', 'cv-station-s');
    if (t.kind === 'cert') {
      sub.appendChild(el('span', 'small muted', t.self_signed ? 'self-signed' : 'by'));
      if (!t.self_signed) sub.appendChild(data('span', 'small', t.issuer_cn || t.issuer_dn));
    } else if (t.kind === 'csr') sub.appendChild(el('span', 'small muted', arr(t.names).length + ' name(s)'));
    else if (t.kind === 'crl') sub.appendChild(el('span', 'small muted', t.count + ' revoked'));
    else sub.appendChild(el('span', 'small muted', t.kind === 'pubkey' ? 'a public key' : (t.readable ? 'a private key (not shown)' : 'a private key, locked')));
    st.appendChild(sub);
    var meta = el('span', 'cv-station-m');
    if (t.kind === 'cert') {
      meta.appendChild(tag(role[0], role[1]));
      meta.appendChild(daysTag(t.not_after, t.not_before));
      if (arr(t.keys).length) meta.appendChild(tag('key', 'ok'));
      if (t.origin === 'store') meta.appendChild(tag('trust store', 'ok'));
    } else if (t.kind === 'csr') meta.appendChild(t.signature_ok === null ? tag('not checked', 'dim') : (t.signature_ok ? tag('signature ✓', 'ok') : tag('signature ✗', 'crit')));
    else if (t.kind === 'crl') meta.appendChild(t.next_update && t.next_update < nowS() ? tag('out of date', 'crit') : tag('current', 'ok'));
    else if (t.kind === 'key') {
      if (arr(t.matches).length) meta.appendChild(tag('fits a certificate', 'ok'));
      if (t.locked) meta.appendChild(tag(t.locked === 'wrong' ? 'wrong password' : 'locked', 'crit'));
    }
    arr(t.aliases || (t.alias ? [t.alias] : [])).slice(0, 2).forEach(function (a) { meta.appendChild(dtag(a, 'dim')); });
    st.appendChild(meta);
    st.onclick = function () { pick(t.id); };
    return st;
  }
  function linkBox(l) {
    var b = el('span', 'cv-link ' + (l.ok ? 'ok' : (l.ok === false ? 'bad' : 'unk')));
    b.appendChild(icon(l.ok ? 'check' : (l.ok === false ? 'close' : 'info'), 13));
    b.appendChild(el('span', 'cv-link-w', l.ok ? 'signed by' : (l.ok === false ? 'does not fit' : 'not checked')));
    if (l.words && l.ok !== true) b.title = l.words;
    return b;
  }
  function endBox(ch) {
    var top = ch.top || {};
    if (top.missing) {
      var g = el('div', 'cv-station gap');
      var t = el('span', 'cv-station-t');
      t.appendChild(icon('cvgap', 15, 'cv-station-ic'));
      t.appendChild(el('b', '', 'Its issuer is not here'));
      g.appendChild(t);
      g.appendChild(data('span', 'cv-station-s small mono', top.missing));
      return [el('span', 'cv-link unk gapl'), g];
    }
    if (top.self_signed) {
      var e = el('span', 'cv-end ' + (top.in_store ? 'ok' : 'warn'));
      e.appendChild(icon(top.in_store ? 'shield' : 'info', 14));
      e.appendChild(el('span', '', top.in_store ? (top.added_from_store ? 'taken from this server’s trust store' : 'in this server’s trust store') : 'not in this server’s trust store'));
      return [e];
    }
    return [];
  }
  function rail(ch, ans, pick, n, many) {
    var box = el('div', 'cv-track');
    var h = el('div', 'cv-track-h');
    h.appendChild(el('b', '', many ? 'Chain ' + n : 'The chain'));
    h.appendChild(el('span', 'small muted', ch.items.length === 1 ? '1 certificate' : ch.items.length + ' certificates, the certificate first'));
    var w = chainWords(ch, ans);
    if (w) h.appendChild(w);
    box.appendChild(h);
    var line = el('div', 'cv-rail');
    line.setAttribute('role', 'tablist');
    ch.items.forEach(function (id, i) {
      if (i > 0) {
        var l = arr(ch.links)[i - 1];
        if (l) line.appendChild(linkBox(l));
      }
      line.appendChild(station(thing(ans, id), ans, pick));
    });
    endBox(ch).forEach(function (x) { line.appendChild(x); });
    box.appendChild(line);
    return box;
  }
  function yard(title, ids, ans, pick, words) {
    var box = el('div', 'cv-track');
    var h = el('div', 'cv-track-h');
    h.appendChild(el('b', '', title));
    if (words) h.appendChild(el('span', 'small muted', words));
    box.appendChild(h);
    var g = el('div', 'cv-yard');
    ids.forEach(function (id) { g.appendChild(station(thing(ans, id), ans, pick)); });
    box.appendChild(g);
    return box;
  }
  function entriesStrip(ans, pick) {
    var box = el('div', 'cv-entries');
    box.appendChild(el('span', 'small muted cv-entries-h', 'Entries'));
    ans.entries.filter(function (e) { return e.alias; }).forEach(function (e) {
      var b = el('button', 'cv-entry k-' + e.kind);
      b.type = 'button';
      b.appendChild(icon(e.kind === 'key' ? 'key' : (e.kind === 'secret' ? 'lock' : 'cert'), 13));
      b.appendChild(data('b', '', e.alias || '(no alias)'));
      b.appendChild(el('span', 'small muted', e.kind === 'key' ? 'private key + ' + Math.max(0, arr(e.items).length - 1) + ' certificate(s)'
        : (e.kind === 'secret' ? 'a secret key (not read)' : (e.kind === 'trusted' ? 'trusted certificate' : 'a certificate'))));
      if (e.created) b.appendChild(data('span', 'small muted', when(e.created)));
      var firstCert = arr(e.items).filter(function (id) { return /^c/.test(id); })[0] || arr(e.items)[0];
      if (firstCert) b.onclick = function () { pick(firstCert); };
      else b.disabled = true;
      box.appendChild(b);
    });
    return box;
  }

  /** The viewer of an answer, into `host`. */
  CV.render = function (host, ans, o) {
    o = o || {};
    clear(host);
    var page = el('div', 'cv-page');
    page.appendChild(summary(ans));
    if (o.before) page.appendChild(o.before);
    var shown = el('div', 'cv-shown');
    var stations = [];
    var pick = function (id) {
      var t = thing(ans, id);
      if (!t) return;
      stations.forEach(function (s) {
        var on = s.dataset.id === id;
        s.classList.toggle('on', on);
        s.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      clear(shown);
      var d = t.kind === 'cert' ? certDetail(t, ans, pick) : (t.kind === 'csr' ? csrDetail(t, ans, pick)
        : (t.kind === 'crl' ? crlDetail(t, ans, pick) : keyDetail(t, ans, pick)));
      shown.appendChild(d);
      if (typeof explainWhatWasDrawn === 'function') { try { explainWhatWasDrawn(shown); } catch (e) { } }
    };
    var tracks = el('div', 'cv-tracks');
    var named = arr(ans.entries).filter(function (e) { return e.alias; });
    var keystore = /^(jks|jceks)$/.test(String(ans.format));
    if (named.length && (keystore || named.length > 1)) tracks.appendChild(entriesStrip(ans, pick));
    var chains = arr(ans.chains);
    var long = chains.filter(function (c) { return c.items.length > 1 || (c.top && c.top.missing); });
    var lone = chains.filter(function (c) { return long.indexOf(c) < 0; });
    if (long.length <= 1 && lone.length <= 1 && chains.length) {
      chains.forEach(function (c, i) { tracks.appendChild(rail(c, ans, pick, i + 1, chains.length > 1)); });
    } else {
      long.forEach(function (c, i) { tracks.appendChild(rail(c, ans, pick, i + 1, long.length > 1)); });
      if (lone.length) {
        tracks.appendChild(yard(long.length ? 'Other certificates' : 'Certificates', lone.map(function (c) { return c.items[0]; }), ans, pick,
                                lone.length + ' certificate(s), each by itself'));
      }
    }
    var rest = ans.things.filter(function (t) { return t.kind !== 'cert'; }).map(function (t) { return t.id; });
    if (rest.length) {
      var also = yard(chains.length ? 'Also in the file' : 'In the file', rest, ans, pick);
      if (chains.length) also.classList.add('also');
      tracks.appendChild(also);
    }
    page.appendChild(tracks);
    page.appendChild(shown);
    host.appendChild(page);
    stations = Array.prototype.slice.call(page.querySelectorAll('.cv-station[data-id]'));
    var first = o.pick || (chains.length ? chains[0].items[0] : (ans.things[0] && ans.things[0].id));
    if (first) pick(first);
  };

  /* ---- the server, tested (1.0.157): an SSL test in the page's own looks ---------------- */
  var GRADE_TONE = {'A+': 'g-ap', A: 'g-a', 'A-': 'g-am', B: 'g-b', C: 'g-c', D: 'g-d', E: 'g-e', F: 'g-f', T: 'g-t', M: 'g-t', '-': 'g-n'};
  function pill2(words, tone, isData) { var p = el('span', 'cv-tp ' + (tone || 'dim'), isData ? undefined : words); if (isData) { p.textContent = words; noI18n(p); } return p; }
  function yesNo(v, goodWhen) {
    if (v === null || v === undefined) return pill2('not known', 'dim');
    var good = goodWhen === undefined ? v : (v === goodWhen);
    return pill2(v ? 'yes' : 'no', good ? 'good' : 'bad');
  }
  function kv(rows) {
    var t = el('div', 'cv-kv');
    rows.forEach(function (r) {
      if (!r) return;
      var k = el('div', 'cv-kv-k', r[0]);
      var v = el('div', 'cv-kv-v');
      if (r[1] && r[1].nodeType) v.appendChild(r[1]); else { v.textContent = r[1] === undefined || r[1] === null || r[1] === '' ? '–' : String(r[1]); noI18n(v); }
      t.appendChild(k);
      t.appendChild(v);
    });
    return t;
  }
  function tcard(ic, title, says) {
    var c = el('section', 'cv-tcard');
    var h = el('div', 'cv-tcard-h');
    h.appendChild(icon(ic, 17));
    var w = el('div', '');
    w.appendChild(el('h4', '', title));
    if (says) w.appendChild(el('p', 'muted small', says));
    h.appendChild(w);
    c.appendChild(h);
    return c;
  }
  var DS_TONE = {secure: 'good', insecure: 'warn', bogus: 'bad', none: 'dim', unknown: 'dim'};
  var DS_WORDS = {secure: 'secure', insecure: 'not signed', bogus: 'fails', none: 'no record', unknown: 'not known'};
  function dnssecCard(d) {
    var c = tcard('shield', 'DNSSEC', 'Every signature checked here, from the root\'s key down - not taken from a resolver\'s word.');
    c.classList.add('cv-dnssec');
    var top = el('div', 'cv-ds-top ' + (DS_TONE[d.state] || 'dim'));
    var big = el('div', 'cv-ds-big');
    big.appendChild(icon(d.state === 'secure' ? 'lock' : d.state === 'bogus' ? 'flag' : 'info', 22));
    big.appendChild(el('b', '', DS_WORDS[d.state] || d.state || 'not known'));
    top.appendChild(big);
    top.appendChild(data('span', 'small', tr(d.says || '')));
    c.appendChild(top);
    var cols = el('div', 'cv-ds-cols');
    var ch = el('div', 'cv-ds-chain');
    ch.appendChild(el('h5', '', 'The chain of trust'));
    (d.chain || []).forEach(function (z, i) {
      var zr = el('div', 'cv-ds-zone ' + (DS_TONE[z.state] || 'dim'));
      var head = el('div', 'cv-ds-zh');
      head.appendChild(el('span', 'cv-ds-node'));
      head.appendChild(data('b', 'mono', z.zone === '.' ? '. (root)' : z.zone));
      head.appendChild(pill2(DS_WORDS[z.state] || z.state, DS_TONE[z.state] || 'dim'));
      zr.appendChild(head);
      var body = el('div', 'cv-ds-zb');
      if ((z.ds || []).length) {
        var dl = el('div', 'cv-ds-line');
        dl.appendChild(el('span', 'muted small', 'DS'));
        z.ds.forEach(function (x) { dl.appendChild(pill2(x.tag + ' · ' + x.alg + ' · ' + x.digest_type, x.key_there ? 'info' : 'dim', true)); });
        body.appendChild(dl);
      }
      if ((z.keys || []).length) {
        var kl = el('div', 'cv-ds-line');
        kl.appendChild(el('span', 'muted small', 'DNSKEY'));
        z.keys.forEach(function (x) { kl.appendChild(pill2(x.role + ' ' + x.tag + ' · ' + x.alg + (x.bits ? ' · ' + x.bits : ''), x.role === 'KSK' ? 'violet' : 'dim', true)); });
        body.appendChild(kl);
      }
      if (z.sig && z.sig.expires) body.appendChild(data('div', 'muted small', tr('the keys signed until {0}').replace('{0}', z.sig.expires)));
      if (z.state !== 'secure' && z.says) body.appendChild(data('div', 'small cv-ds-why', tr(z.says)));
      zr.appendChild(body);
      ch.appendChild(zr);
    });
    if (!(d.chain || []).length) ch.appendChild(el('p', 'muted small', 'Nothing was asked.'));
    cols.appendChild(ch);
    var rc = el('div', 'cv-ds-recs');
    rc.appendChild(el('h5', '', 'The answers checked'));
    (d.records || []).forEach(function (x) {
      var row = el('div', 'cv-ds-rec ' + (DS_TONE[x.state] || 'dim'));
      row.appendChild(icon(x.state === 'secure' ? 'check' : x.state === 'bogus' ? 'close' : 'info', 14));
      var w = el('div', '');
      var t = el('div', 'cv-ds-rt');
      t.appendChild(pill2(x.type, 'dim', true));
      t.appendChild(data('code', '', x.name));
      t.appendChild(pill2(DS_WORDS[x.state] || x.state, DS_TONE[x.state] || 'dim'));
      w.appendChild(t);
      if ((x.values || []).length) w.appendChild(data('div', 'mono small cv-ds-val', x.values.slice(0, 4).join('  ·  ')));
      if (x.says) w.appendChild(data('div', 'muted small', tr(x.says)));
      row.appendChild(w);
      rc.appendChild(row);
    });
    var rs = d.resolver || {};
    var rl = el('div', 'cv-ds-res muted small');
    rl.appendChild(document.createTextNode(tr('Asked through {0}').replace('{0}', (rs.servers || []).join(', ') || '-')));
    if (rs.ad !== null && rs.ad !== undefined) rl.appendChild(document.createTextNode(' · ' + tr(rs.ad ? 'the resolver says it validated (AD)' : 'the resolver does not say it validated (no AD)')));
    if (rs.note) rl.appendChild(document.createTextNode(' · ' + tr(rs.note)));
    rc.appendChild(rl);
    cols.appendChild(rc);
    c.appendChild(cols);
    return c;
  }
  CV.serverTest = function (pane, ol) {
    clear(pane);
    var wait = el('div', 'cv-tscan-wait');
    var spin = el('div', 'cv-tspin');
    wait.appendChild(spin);
    wait.appendChild(el('b', '', 'Testing the server…'));
    wait.appendChild(el('span', 'muted small', 'Every protocol, cipher and key exchange it speaks, how twenty clients would connect, what it says over HTTP - a few hundred short connections, up to a minute and a half.'));
    pane.appendChild(wait);
    var capi = CV.capi || (window.ACME_CERTS && window.ACME_CERTS.api);
    var body = {target: ol.host + ':' + ol.port, sni: ol.sni || undefined};
    (capi ? capi('certs/tlsscan', body, 115) : api('certs/tlsscan', body, 115)).then(function (r) {
      clear(pane);
      report(pane, r);
    }).catch(function (e) {
      clear(pane);
      var b = el('div', 'cv-tscan-wait bad');
      b.appendChild(icon('flag', 26));
      b.appendChild(el('b', '', 'The server could not be tested'));
      b.appendChild(data('span', '', wordsOf(e)));
      var again = cmdButton('Try again', 'refresh', '');
      again.onclick = function () { CV.serverTest(pane, ol); };
      b.appendChild(again);
      pane.appendChild(b);
    });
  };
  function report(pane, r) {
    var wrap = el('div', 'cv-trep');
    if (r.error) {
      var e = el('div', 'cv-tscan-wait bad');
      e.appendChild(icon('flag', 26));
      e.appendChild(data('b', '', r.error));
      wrap.appendChild(e);
      pane.appendChild(wrap);
      return;
    }
    var rt = r.rating || {};
    /* the hero: the grade and its four bars */
    var hero = el('div', 'cv-thero ' + (GRADE_TONE[rt.grade] || 'g-n'));
    var badge = el('div', 'cv-grade');
    badge.appendChild(data('b', '', rt.grade || '-'));
    hero.appendChild(badge);
    var hw = el('div', 'cv-thero-w');
    var ht = el('div', 'cv-thero-t');
    ht.appendChild(data('b', 'mono', r.host + ':' + r.port));
    if (r.sni && r.sni !== r.host) ht.appendChild(pill2('SNI ' + r.sni, 'dim', true));
    hw.appendChild(ht);
    hw.appendChild(data('div', 'muted small', tr('{0} connections in {1} s').replace('{0}', r.connections || 0).replace('{1}', ((r.took_ms || 0) / 1000).toFixed(1)) + (r.partial ? ' · ' + tr('not everything was asked in time') : '')));
    var bars = el('div', 'cv-bars');
    [['certificate', 'Certificate'], ['protocols', 'Protocol support'], ['key_exchange', 'Key exchange'], ['ciphers', 'Cipher strength']].forEach(function (x) {
      var v = (rt.scores || {})[x[0]] || 0;
      var row = el('div', 'cv-bar');
      row.appendChild(el('span', 'cv-bar-l', x[1]));
      var tr_ = el('div', 'cv-bar-t');
      var fill = el('span', v >= 80 ? 'good' : v >= 50 ? 'warn' : 'bad');
      fill.style.width = '0%';
      setTimeout(function () { fill.style.width = v + '%'; }, 60);
      tr_.appendChild(fill);
      row.appendChild(tr_);
      row.appendChild(data('span', 'cv-bar-v', String(v)));
      bars.appendChild(row);
    });
    hw.appendChild(bars);
    hero.appendChild(hw);
    wrap.appendChild(hero);
    /* what decides it, as banners */
    var notes = el('div', 'cv-tnotes');
    var note = function (tone, words, isData) {
      var n = el('div', 'cv-tnote ' + tone);
      n.appendChild(icon(tone === 'good' ? 'check' : tone === 'bad' ? 'flag' : 'info', 15));
      n.appendChild(isData ? data('span', '', words) : el('span', '', words));
      notes.appendChild(n);
    };
    (rt.caps || []).forEach(function (c) { note(c.grade === 'T' || c.grade === 'F' ? 'bad' : 'warn', tr('Grade capped to {0}: {1}').replace('{0}', c.grade).replace('{1}', tr(c.why)), true); });
    var protos = r.protocols || [];
    var on = function (n) { return protos.some(function (p) { return p.name === n && p.offered; }); };
    if (on('TLS 1.3')) note('good', 'This server supports TLS 1.3.'); else note('warn', 'This server does not support TLS 1.3.');
    if ((r.groups || {}).pqc && r.groups.pqc.length) note('good', tr('Post-quantum key exchange: {0}').replace('{0}', r.groups.pqc.join(', ')), true);
    else if (on('TLS 1.3')) note('warn', 'This server does not support post-quantum (PQC) key exchange.');
    var hs = (r.http || {}).hsts;
    if (hs && hs.max_age >= 15552000) note('good', 'HTTP Strict Transport Security (HSTS) with a long duration.');
    else if (hs) note('warn', 'HSTS is set, but for less than 180 days.');
    else if (r.http && !r.http.error) note('warn', 'No HTTP Strict Transport Security (HSTS).');
    var tl = r.tlsa || {};
    if (tl.records && tl.records.length) {
      if (tl.matches) note(tl.dnssec ? 'good' : 'warn', tl.dnssec ? 'DANE: a TLSA record matches the certificate served, DNSSEC-validated.' : 'DANE: a TLSA record matches the certificate served - but the TLSA record is not DNSSEC-validated, so DANE clients ignore it.');
      else note('bad', 'DANE: the TLSA records match nothing the server sends - clients that check DANE refuse it.');
    }
    var dsc = r.dnssec || {};
    if (dsc.state === 'secure') note('good', 'DNSSEC: every answer is signed and checks out from the root.');
    else if (dsc.state === 'insecure') note('warn', 'DNSSEC: the name is not signed.');
    else if (dsc.state === 'bogus') note('bad', tr('DNSSEC fails: {0}').replace('{0}', tr(dsc.says || '')), true);
    var rv = r.revocation || {};
    if (rv.state === 'revoked') note('bad', 'The certificate is REVOKED by its CA.');
    else if (rv.state === 'good') note('good', 'Not revoked - its CA says so.');
    if ((r.heartbleed || {}).state === 'yes') note('bad', 'Heartbleed: the server gives away its memory.');
    if ((r.caa || {}).records && r.caa.records.length) note('good', 'A DNS CAA policy is found for this name.');
    else if (r.caa && !r.caa.error) note('warn', 'No DNS CAA policy for this name.');
    wrap.appendChild(notes);
    /* the sub-pages */
    var subs = el('div', 'cv-subtabs');
    var panes = {};
    var go = function (k) {
      subs.querySelectorAll('.cv-subtab').forEach(function (x) { x.classList.toggle('on', x.dataset.k === k); });
      Object.keys(panes).forEach(function (x) { panes[x].hidden = x !== k; });
    };
    [['sum', 'Summary', 'pulse'], ['conf', 'Protocols and ciphers', 'lock'], ['deep', 'Chain, revocation and probes', 'key'], ['sim', 'Clients', 'people'], ['http', 'HTTP and DNS', 'globe']].forEach(function (x, i) {
      var b = el('button', 'cv-subtab' + (i ? '' : ' on'));
      b.type = 'button';
      b.dataset.k = x[0];
      b.appendChild(icon(x[2], 14));
      b.appendChild(el('span', '', x[1]));
      b.onclick = function () { go(x[0]); };
      subs.appendChild(b);
      panes[x[0]] = el('div', 'cv-subpane');
      panes[x[0]].hidden = i > 0;
    });
    wrap.appendChild(subs);
    /* Summary: the certificate, the weaknesses */
    var g1 = el('div', 'cv-tgrid');
    var c = r.cert || {};
    var cc = tcard('lock', 'The certificate served');
    var ch = r.chain || {};
    cc.appendChild(kv([
      ['Name', c.cn], ['Names', (c.names || []).map(function (n) { return n[1] || n; }).join(', ')],
      ['Issued by', c.issuer],
      ['Key', c.key ? (c.key.algo + ' ' + (c.key.bits || '') + (c.key.curve ? ' ' + c.key.curve : '')) : ''],
      ['Signed with', c.sig_alg],
      ['Valid until', c.not_after ? when(c.not_after) : ''],
      ['Trusted here', ch.trusted === true ? pill2('yes', 'good') : ch.trusted === false ? (function () { var w = el('span', ''); w.appendChild(pill2('no', 'bad')); w.appendChild(data('span', 'muted small', ' ' + (ch.why || ''))); return w; })() : pill2('not known', 'dim')],
      ['Certificates sent', String(ch.sent || 0)],
      ['Certificate Transparency', yesNo(c.ct)],
      ['OCSP Must Staple', yesNo(!!c.must_staple, true)],
      ['Revocation', (function () {
        var w = el('span', '');
        var how = [(c.ocsp && c.ocsp.length) ? 'OCSP' : '', (c.crl && c.crl.length) ? 'CRL' : ''].filter(Boolean).join(', ');
        if (rv.state === 'revoked' || rv.state === 'good') w.appendChild(pill2(rv.state === 'revoked' ? 'revoked' : 'not revoked', rv.state === 'revoked' ? 'bad' : 'good'));
        if (how) w.appendChild(data('span', 'muted small', ' ' + how));
        if (!w.childNodes.length) w.textContent = '–';
        return w;
      })()]
    ]));
    g1.appendChild(cc);
    var vc = tcard('shield', 'Known weaknesses', 'What the answers show - each said as sure as it is.');
    var vl = el('div', 'cv-vulns');
    (r.vulns || []).forEach(function (v) {
      var row = el('div', 'cv-vuln ' + v.tone);
      row.appendChild(el('span', 'cv-dot'));
      row.appendChild(el('b', '', v.name));
      row.appendChild(el('span', 'small', v.says));
      vl.appendChild(row);
    });
    vc.appendChild(vl);
    g1.appendChild(vc);
    panes.sum.appendChild(g1);
    /* Protocols and ciphers */
    var g2 = el('div', 'cv-tgrid');
    var pc = tcard('lock', 'Protocols');
    var pl = el('div', 'cv-protos');
    protos.forEach(function (p) {
      var row = el('div', 'cv-proto');
      row.appendChild(data('b', '', p.name));
      var bad = /SSL/.test(p.name) || p.name === 'TLS 1.0' || p.name === 'TLS 1.1';
      row.appendChild(pill2(p.offered ? 'yes' : 'no', p.offered ? (bad ? 'bad' : 'good') : (bad ? 'good' : (p.name === 'TLS 1.3' ? 'warn' : 'dim'))));
      pl.appendChild(row);
    });
    pc.appendChild(pl);
    var gc = tcard('key', 'Key exchange groups');
    var gg = r.groups || {};
    var gchips = function (label, list, pqc) {
      var w = el('div', 'cv-gw');
      w.appendChild(el('span', 'muted small', label));
      var row = el('div', 'cv-chips');
      if (!list || !list.length) row.appendChild(el('span', 'muted small', 'none'));
      (list || []).forEach(function (g) { row.appendChild(pill2(g, (pqc || []).indexOf(g) >= 0 ? 'violet' : 'info', true)); });
      w.appendChild(row);
      return w;
    };
    gc.appendChild(gchips('TLS 1.3', gg.tls13, gg.pqc));
    gc.appendChild(gchips('TLS 1.2 (ECDHE)', gg.tls12));
    var fc = tcard('gear', 'Protocol details');
    var f = r.features || {};
    fc.appendChild(kv([
      ['Secure renegotiation', yesNo(f.secure_renegotiation)],
      ['Extended master secret', yesNo(f.extended_master_secret)],
      ['Downgrade protection (TLS_FALLBACK_SCSV)', yesNo(f.fallback_scsv)],
      ['Session tickets', yesNo(f.session_tickets, f.session_tickets)],
      ['OCSP stapling', yesNo(f.ocsp_stapling)],
      ['ALPN', (f.alpn && f.alpn.length) ? f.alpn.join(', ') : tr('no')],
      ['TLS compression', yesNo(f.compression, false)],
      ['Heartbeat extension', yesNo(f.heartbeat, false)],
      ['Encrypt-then-MAC', yesNo(f.encrypt_then_mac, f.encrypt_then_mac)],
      ['A name it does not know (SNI)', f.unknown_sni],
      ['Session resumption (ID)', yesNo((f.resumption || {}).id, (f.resumption || {}).id)],
      ['Session resumption (ticket)', yesNo((f.resumption || {}).ticket, (f.resumption || {}).ticket)],
      ['SCTs in the handshake', f.sct_tls ? String(f.sct_tls) : tr('no')]
    ]));
    var left = el('div', 'cv-tcol');
    left.appendChild(pc);
    left.appendChild(gc);
    left.appendChild(fc);
    g2.appendChild(left);
    var sc = tcard('list', 'Cipher suites', 'In the server\'s order where it has one; the strength and what it trades with.');
    Object.keys(r.suites || {}).forEach(function (pn) {
      var grp = r.suites[pn];
      var head = el('div', 'cv-sh');
      head.appendChild(data('b', '', pn));
      head.appendChild(el('span', 'muted small', grp.server_order === true ? 'the server\'s order' : grp.server_order === false ? 'the server has no order of its own' : ''));
      sc.appendChild(head);
      var tb = el('div', 'cv-suites');
      (grp.suites || []).forEach(function (x) {
        var row = el('div', 'cv-suite ' + x.tone);
        var nm = data('code', '', x.name);
        nm.title = x.code;
        row.appendChild(nm);
        var meta = el('span', 'cv-suite-m');
        var bits = [];
        if (x.group) bits.push(x.group + (x.eq_rsa ? ' (≈ ' + x.eq_rsa + ' RSA)' : ''));
        if (x.dh_bits) bits.push('DH ' + x.dh_bits);
        meta.appendChild(data('span', 'muted small', bits.join(' · ')));
        if (x.fs) meta.appendChild(pill2('FS', 'good', true));
        (x.weak || []).forEach(function (w) { if (w !== 'no forward secrecy') meta.appendChild(pill2(w, x.tone === 'bad' ? 'bad' : 'warn')); });
        row.appendChild(meta);
        row.appendChild(data('b', 'cv-suite-b', String(x.bits)));
        tb.appendChild(row);
      });
      sc.appendChild(tb);
    });
    g2.appendChild(sc);
    panes.conf.appendChild(g2);
    /* Clients */
    var smc = tcard('people', 'Handshake simulation', 'How each client would connect - what it offers, what the server picks. Trust is not judged here.');
    var stb = el('div', 'cv-sims');
    (r.sims || []).forEach(function (x) {
      var row = el('div', 'cv-sim ' + (x.ok ? 'ok' : 'bad'));
      row.appendChild(data('b', '', x.client));
      if (x.ok) {
        row.appendChild(pill2(x.proto, x.proto === 'TLS 1.3' ? 'good' : x.proto === 'TLS 1.2' ? 'info' : 'warn', true));
        row.appendChild(data('code', '', x.suite));
        var m = el('span', 'cv-sim-m');
        if (x.group) m.appendChild(data('span', 'muted small', x.group));
        if (x.fs) m.appendChild(pill2('FS', 'good', true));
        row.appendChild(m);
      } else {
        var e = el('span', 'cv-sim-e');
        e.appendChild(pill2('fails', 'bad'));
        e.appendChild(data('span', 'small', ' ' + x.why));
        row.appendChild(e);
      }
      stb.appendChild(row);
    });
    smc.appendChild(stb);
    panes.sim.appendChild(smc);
    /* HTTP and DNS */
    var g4 = el('div', 'cv-tgrid');
    var hc = tcard('globe', 'HTTP', 'GET / over TLS: the answer and its security headers.');
    var h = r.http;
    if (!h) hc.appendChild(el('p', 'muted small', 'Not asked - the port is not one of HTTPS, and the server offers no HTTP in ALPN.'));
    else if (h.error && !h.status) hc.appendChild(data('p', 'bad small', h.error));
    else {
      hc.appendChild(kv([
        ['Status', String(h.status) + ' ' + (h.reason || '')], ['Server', h.server],
        ['Redirects to', h.location], ['HTTP/2', yesNo(h.h2)],
        ['HSTS', h.hsts ? (function () { var w = el('span', ''); w.appendChild(pill2(tr('{0} days').replace('{0}', Math.round(h.hsts.max_age / 86400)), h.hsts.max_age >= 15552000 ? 'good' : 'warn', true)); if (h.hsts.subdomains) w.appendChild(pill2('includeSubDomains', 'info', true)); if (h.hsts.preload) w.appendChild(pill2('preload', 'info', true)); return w; })() : pill2('no', 'bad')]
      ]));
      var sh = el('div', 'cv-heads');
      ['content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy'].forEach(function (k) {
        var v = (h.headers || {})[k];
        var row = el('div', 'cv-head ' + (v ? 'on' : 'off'));
        row.appendChild(icon(v ? 'check' : 'close', 13));
        row.appendChild(data('code', '', k));
        if (v) row.appendChild(data('span', 'muted small', v.length > 120 ? v.slice(0, 120) + '…' : v));
        sh.appendChild(row);
      });
      hc.appendChild(sh);
    }
    g4.appendChild(hc);
    var dc = tcard('globe', 'DNS CAA', 'Which CAs may issue for the name (RFC 8659).');
    var caa = r.caa || {};
    if (caa.error) dc.appendChild(data('p', 'muted small', caa.error));
    else if (!caa.records || !caa.records.length) dc.appendChild(el('p', 'muted small', 'No CAA record - any CA may issue for it.'));
    else {
      dc.appendChild(data('p', 'small', tr('At {0}:').replace('{0}', caa.name)));
      var cl = el('div', 'cv-caa');
      caa.records.forEach(function (x) { cl.appendChild(data('code', '', x)); });
      dc.appendChild(cl);
    }
    g4.appendChild(dc);
    var tc = tcard('key', 'DANE (TLSA)', 'The certificate or key pinned in DNS (RFC 6698), matched against the chain served.');
    if (tl.error) tc.appendChild(data('p', 'muted small', tl.error));
    else if (!tl.records || !tl.records.length) tc.appendChild(data('p', 'muted small', tr('No TLSA record at {0}.').replace('{0}', tl.name || '')));
    else {
      tc.appendChild(kv([['Asked', tl.name], ['DNSSEC-validated', tl.dnssec_state ? pill2(DS_WORDS[tl.dnssec_state] || tl.dnssec_state, DS_TONE[tl.dnssec_state] || 'dim') : yesNo(tl.dnssec)], ['Matches', yesNo(tl.matches)]]));
      var tll = el('div', 'cv-tlsa');
      tl.records.forEach(function (x) {
        var row = el('div', 'cv-tlsa-r ' + (x.match ? 'ok' : 'bad'));
        row.appendChild(icon(x.match ? 'check' : 'close', 14));
        var w = el('div', '');
        w.appendChild(data('code', '', x.text));
        w.appendChild(el('span', 'muted small', x.usage + ' · ' + x.selector + ' · ' + x.matching));
        row.appendChild(w);
        tll.appendChild(row);
      });
      tc.appendChild(tll);
    }
    g4.appendChild(tc);
    panes.http.appendChild(g4);
    panes.http.appendChild(dnssecCard(dsc));
    deepPane(panes.deep, r);
    Object.keys(panes).forEach(function (k) { wrap.appendChild(panes[k]); });
    pane.appendChild(wrap);
  }

  /* 1.0.161: the chain, revocation and the deeper probes */
  var ST_TONE = {good: 'good', revoked: 'bad', unknown: 'dim', '': 'dim'};
  function stPill(st) { return pill2(st === 'good' ? 'not revoked' : st === 'revoked' ? 'revoked' : st ? st : 'no answer', ST_TONE[st] || 'warn'); }
  function deepPane(pane, r) {
    var g = el('div', 'cv-tgrid');
    /* revocation */
    var rv = r.revocation || {};
    var rc = tcard('ban', 'Revocation', 'The certificate asked about everywhere it names: the answer stapled to the handshake, its OCSP responder, its CRL.');
    var top = el('div', 'cv-ds-top ' + (rv.state === 'good' ? 'good' : rv.state === 'revoked' ? 'bad' : 'dim'));
    var big = el('div', 'cv-ds-big');
    big.appendChild(icon(rv.state === 'good' ? 'check' : rv.state === 'revoked' ? 'flag' : 'info', 22));
    big.appendChild(el('b', '', rv.state === 'good' ? 'not revoked' : rv.state === 'revoked' ? 'REVOKED' : 'not known'));
    top.appendChild(big);
    top.appendChild(data('span', 'small', tr(rv.says || '')));
    rc.appendChild(top);
    var src = function (label, x, extra) {
      var w = el('div', 'cv-rev');
      var h = el('div', 'cv-rev-h');
      h.appendChild(el('b', '', label));
      if (!x) { h.appendChild(pill2('not there', 'dim')); w.appendChild(h); return w; }
      h.appendChild(x.error ? pill2('failed', 'warn') : stPill(x.status));
      if (x.ms) h.appendChild(data('span', 'muted small', x.ms + ' ms'));
      w.appendChild(h);
      var rows = [];
      if (x.url) rows.push(['Address', x.url]);
      if (x.error) rows.push(['Error', x.error]);
      if (x.response && x.response !== 'successful') rows.push(['Response', x.response]);
      if (x.this) rows.push(['This update', typeof x.this === 'number' ? when(x.this) : x.this]);
      if (x.next) rows.push(['Next update', typeof x.next === 'number' ? when(x.next) : x.next]);
      if (x.revoked_at) rows.push(['Revoked', typeof x.revoked_at === 'number' ? when(x.revoked_at) : x.revoked_at]);
      if (x.reason) rows.push(['Reason', x.reason]);
      (extra || []).forEach(function (e) { rows.push(e); });
      if (rows.length) w.appendChild(kv(rows));
      return w;
    };
    rc.appendChild(src('Stapled OCSP answer', rv.stapled));
    rc.appendChild(src('OCSP responder', rv.ocsp));
    var crl = rv.crl;
    rc.appendChild(src('CRL', crl, crl && !crl.error ? [['Entries', String(crl.entries || 0)], ['Size', Math.max(1, Math.round((crl.bytes || 0) / 1024)) + ' kB']] : []));
    rc.appendChild(kv([['OCSP Must Staple', yesNo(!!rv.must_staple, true)], ['SCTs in the certificate', yesNo(rv.sct_embedded)]]));
    g.appendChild(rc);
    /* the chain */
    var ch = r.chain || {};
    var cc = tcard('list', 'The chain sent', 'Each certificate in the order the server sends it - each must be followed by its issuer.');
    (ch.issues || []).forEach(function (x) {
      var n = el('div', 'cv-tnote warn');
      n.appendChild(icon('info', 15));
      n.appendChild(el('span', '', x));
      cc.appendChild(n);
    });
    var cl = el('div', 'cv-chain2');
    (ch.certs || []).forEach(function (x) {
      var row = el('div', 'cv-cc ' + (x.tone || 'dim'));
      var hd = el('div', 'cv-cc-h');
      hd.appendChild(data('span', 'cv-cc-n', String(x.n + 1)));
      hd.appendChild(data('b', '', x.subject));
      if (x.n === 0) hd.appendChild(pill2('server', 'info'));
      else if (x.self_signed) hd.appendChild(pill2('root', 'violet'));
      else if (x.ca) hd.appendChild(pill2('intermediate', 'dim'));
      row.appendChild(hd);
      row.appendChild(data('div', 'muted small', tr('issued by {0}').replace('{0}', x.issuer || '') + ' · ' + (x.key || '') + ' · ' + (x.sig || '') + ' · ' + tr('until {0}').replace('{0}', when(x.not_after))));
      if ((x.notes || []).length) {
        var nl = el('div', 'cv-chips');
        x.notes.forEach(function (w) { nl.appendChild(pill2(w, x.tone === 'bad' ? 'bad' : 'warn')); });
        row.appendChild(nl);
      }
      var fp = data('div', 'mono small cv-cc-fp', 'SHA-256 ' + (x.sha256 || '').replace(/(..)(?=.)/g, '$1:'));
      row.appendChild(fp);
      cl.appendChild(row);
    });
    if (!(ch.certs || []).length) cl.appendChild(el('p', 'muted small', 'Nothing was sent.'));
    cc.appendChild(cl);
    g.appendChild(cc);
    /* Diffie-Hellman */
    var dh = r.dh || {};
    var dc = tcard('key', 'Diffie-Hellman', 'The parameters of the key exchange, and whether the server\'s half is new on each connection.');
    var d = dh.dhe;
    dc.appendChild(kv([
      ['DHE', d ? pill2(d.bits + ' bits', d.tone === 'good' ? 'good' : d.tone, true) : pill2('not offered', 'dim')],
      d ? ['The prime', d.known || tr('one of its own')] : null,
      d ? ['Safe prime', yesNo(d.safe)] : null,
      d ? ['Generator', d.g >= 0 ? String(d.g) : tr('large')] : null,
      d ? ['What it means', tr(d.says || '')] : null,
      d ? ['DHE value reused', yesNo(d.reuse, false)] : null,
      ['ECDHE key reused', yesNo(dh.ecdhe_reuse, false)],
      ['TLS 1.3 key share reused', yesNo(dh.tls13_reuse, false)]
    ]));
    g.appendChild(dc);
    /* signature algorithms */
    var sc = tcard('lock', 'Signature algorithms (TLS 1.2)', 'Each offered alone - those the server signs its key exchange with.');
    if (!r.sigalgs) sc.appendChild(el('p', 'muted small', 'Not tested - no TLS 1.2 with forward secrecy.'));
    else if (!r.sigalgs.length) sc.appendChild(el('p', 'muted small', 'None was taken alone.'));
    else {
      var sl = el('div', 'cv-chips');
      r.sigalgs.forEach(function (x) { var p = pill2(x.name, x.tone, true); p.title = x.code; sl.appendChild(p); });
      sc.appendChild(sl);
    }
    g.appendChild(sc);
    /* intolerance, heartbleed, CCS */
    var ic = tcard('shield', 'Probes', 'Hellos a server must take as it takes a plain one - and two old bugs, asked safely.');
    var il = el('div', 'cv-vulns');
    (r.intolerance || []).forEach(function (x) {
      var row = el('div', 'cv-vuln ' + (x.ok ? 'good' : 'warn'));
      row.appendChild(el('span', 'cv-dot'));
      row.appendChild(el('b', '', x.name));
      row.appendChild(data('span', 'small', x.ok ? tr('answered: {0}').replace('{0}', x.said) : tr('refused: {0}').replace('{0}', x.said)));
      il.appendChild(row);
    });
    [['Heartbleed', r.heartbleed], ['CCS injection (CVE-2014-0224)', r.ccs]].forEach(function (p) {
      var x = p[1] || {};
      var row = el('div', 'cv-vuln ' + (x.state === 'yes' ? 'bad' : x.state === 'no' ? 'good' : 'dim'));
      row.appendChild(el('span', 'cv-dot'));
      row.appendChild(el('b', '', p[0]));
      row.appendChild(el('span', 'small', x.says || 'not tested'));
      il.appendChild(row);
    });
    ic.appendChild(il);
    g.appendChild(ic);
    pane.appendChild(g);
  }

  /* 1.0.161: the domain - DNS, mail, name servers, who holds it */
  CV.domainInfo = function (pane, name) {
    clear(pane);
    var wait = el('div', 'cv-tscan-wait');
    wait.appendChild(el('div', 'cv-tspin'));
    wait.appendChild(el('b', '', 'Looking at the domain…'));
    wait.appendChild(el('span', 'muted small', 'Its records, its name servers one by one, its mail\'s security, DNSSEC from the root, the registry (RDAP and WHOIS) and the networks of its addresses - up to a minute.'));
    pane.appendChild(wait);
    var capi = CV.capi || (window.ACME_CERTS && window.ACME_CERTS.api);
    (capi ? capi('certs/domaininfo', {name: name}, 75) : api('certs/domaininfo', {name: name}, 75)).then(function (o) {
      clear(pane);
      domainReport(pane, o);
    }).catch(function (e) {
      clear(pane);
      var b = el('div', 'cv-tscan-wait bad');
      b.appendChild(icon('flag', 26));
      b.appendChild(el('b', '', 'The domain could not be looked at'));
      b.appendChild(data('span', '', wordsOf(e)));
      var again = cmdButton('Try again', 'refresh', '');
      again.onclick = function () { CV.domainInfo(pane, name); };
      b.appendChild(again);
      pane.appendChild(b);
    });
  };
  var EV_WORDS = {registration: 'Registered', expiration: 'Expires', 'last changed': 'Last changed', 'last update of RDAP database': 'Registry data of', transfer: 'Transferred', reregistration: 'Registered again'};
  function isoDay(t) { return String(t || '').replace('T', ' ').replace(/(\.\d+)?Z?$/, '').slice(0, 16); }
  function recList(rows, type) {
    var w = el('div', 'cv-recs');
    rows.forEach(function (x) {
      var row = el('div', 'cv-rec');
      row.appendChild(pill2(type, 'dim', true));
      row.appendChild(data('code', '', x.text));
      row.appendChild(data('span', 'muted small cv-rec-ttl', 'TTL ' + x.ttl));
      w.appendChild(row);
    });
    return w;
  }
  function contactCard(e) {
    var c = el('div', 'cv-contact');
    var h = el('div', 'cv-contact-h');
    h.appendChild(icon((e.kind === 'org' || e.org) && !e.name ? 'people' : 'person', 16));
    h.appendChild(data('b', '', e.name || e.org || e.handle || '–'));
    (e.roles || []).forEach(function (rl) { h.appendChild(pill2(rl, rl === 'registrant' ? 'violet' : rl === 'registrar' ? 'info' : rl === 'abuse' ? 'warn' : 'dim', true)); });
    c.appendChild(h);
    c.appendChild(kv([
      e.org && e.name ? ['Organisation', e.org] : null,
      e.email ? ['E-mail', e.email.join(', ')] : null,
      e.phone ? ['Phone', e.phone.join(', ')] : null,
      e.address ? ['Address', e.address] : null,
      e.country ? ['Country', e.country] : null,
      e.url ? ['Web', e.url] : null,
      e.handle ? ['Handle', e.handle] : null,
      e.iana_id ? ['IANA ID', String(e.iana_id)] : null,
      e.under ? ['Under', e.under] : null,
      e.remarks ? ['Remarks', e.remarks] : null
    ]));
    return c;
  }
  function domainReport(pane, o) {
    var wrap = el('div', 'cv-trep cv-dom');
    var hero = el('div', 'cv-dhero');
    var hb = el('div', 'cv-dhero-ic');
    hb.appendChild(icon('globe', 28));
    hero.appendChild(hb);
    var hw = el('div', 'cv-thero-w');
    var ht = el('div', 'cv-thero-t');
    ht.appendChild(data('b', 'mono', o.domain || o.name));
    if (o.name !== o.domain) ht.appendChild(pill2(o.name, 'dim', true));
    if (o.zone && o.zone !== o.domain) ht.appendChild(pill2(tr('zone {0}').replace('{0}', o.zone), 'info', true));
    hw.appendChild(ht);
    var rd = o.rdap || {};
    var line = [];
    if ((rd.registrar || {}).name) line.push(tr('registrar {0}').replace('{0}', rd.registrar.name));
    (rd.events || []).forEach(function (e) { if (e.action === 'expiration') line.push(tr('expires {0}').replace('{0}', isoDay(e.date))); });
    line.push(tr('looked at in {0} s').replace('{0}', ((o.took_ms || 0) / 1000).toFixed(1)));
    hw.appendChild(data('div', 'muted small', line.join(' · ')));
    hero.appendChild(hw);
    wrap.appendChild(hero);
    var notes = el('div', 'cv-tnotes');
    (o.summary || []).forEach(function (x) {
      var n = el('div', 'cv-tnote ' + (x.tone === 'dim' ? 'warn' : x.tone));
      n.appendChild(icon(x.tone === 'good' ? 'check' : x.tone === 'bad' ? 'flag' : 'info', 15));
      n.appendChild(data('span', '', tr(x.text)));
      notes.appendChild(n);
    });
    wrap.appendChild(notes);
    var subs = el('div', 'cv-subtabs');
    var panes = {};
    var go = function (k) {
      subs.querySelectorAll('.cv-subtab').forEach(function (x) { x.classList.toggle('on', x.dataset.k === k); });
      Object.keys(panes).forEach(function (x) { panes[x].hidden = x !== k; });
    };
    [['dns', 'DNS records', 'db'], ['ns', 'Name servers and DNSSEC', 'net'], ['mail', 'Mail', 'mail'], ['who', 'Who holds it', 'person'], ['ips', 'Addresses', 'router'], ['whois', 'WHOIS', 'terminal']].forEach(function (x, i) {
      var b = el('button', 'cv-subtab' + (i ? '' : ' on'));
      b.type = 'button';
      b.dataset.k = x[0];
      b.appendChild(icon(x[2], 14));
      b.appendChild(el('span', '', x[1]));
      b.onclick = function () { go(x[0]); };
      subs.appendChild(b);
      panes[x[0]] = el('div', 'cv-subpane');
      panes[x[0]].hidden = i > 0;
    });
    wrap.appendChild(subs);
    var dns = o.dns || {};
    /* DNS records */
    var g1 = el('div', 'cv-tgrid');
    var rcard = tcard('db', tr('The records of {0}').replace('{0}', o.name), 'Asked through the public resolvers of Settings → DNS.');
    var any = false;
    [['A', 'A'], ['AAAA', 'AAAA'], ['CNAME', 'CNAME'], ['HTTPS', 'HTTPS'], ['SVCB', 'SVCB'], ['CAA', 'CAA'], ['MX', 'MX'], ['TXT', 'TXT'], ['TLSA', 'TLSA']].forEach(function (x) {
      var rows = dns[x[0]] || [];
      if (rows.length) { any = true; rcard.appendChild(recList(rows, x[1])); }
    });
    if (!any) rcard.appendChild(el('p', 'muted small', 'No record.'));
    g1.appendChild(rcard);
    var zcard = tcard('db', tr('The zone {0}').replace('{0}', o.zone || ''), 'Its apex: name servers, SOA and the records the name has none of.');
    [['NS', 'NS'], ['MX_ZONE', 'MX'], ['TXT_ZONE', 'TXT'], ['CAA_ZONE', 'CAA']].forEach(function (x) {
      var rows = dns[x[0]] || [];
      if (rows.length) zcard.appendChild(recList(rows, x[1]));
    });
    var soa = o.soa;
    if (soa && soa.serial !== undefined) {
      zcard.appendChild(el('h5', '', 'SOA'));
      zcard.appendChild(kv([['Primary server', soa.mname], ['Responsible', soa.rname], ['Serial', String(soa.serial)], ['Refresh', soa.refresh + ' s'], ['Retry', soa.retry + ' s'], ['Expire', soa.expire + ' s'], ['Negative TTL', soa.minimum + ' s']]));
    }
    g1.appendChild(zcard);
    panes.dns.appendChild(g1);
    /* name servers */
    var ns = o.ns || {};
    var nc = tcard('net', 'Name servers', 'Each asked directly, without recursion: it must answer with authority, and all must give one SOA serial.');
    if (ns.error) nc.appendChild(data('p', 'bad small', ns.error));
    nc.appendChild(kv([['Name servers', String(ns.count || 0)], ['Same serial everywhere', yesNo(ns.consistent)], ['All answer', yesNo(ns.all_answer)], ['With authority', yesNo(ns.authoritative)], ['Networks (/24)', String(ns.networks || 0)]]));
    var nl = el('div', 'cv-nsl');
    (ns.servers || []).forEach(function (x) {
      var row = el('div', 'cv-ns ' + (x.error ? 'bad' : x.aa === false ? 'warn' : 'ok'));
      row.appendChild(icon(x.error ? 'close' : 'check', 14));
      var w = el('div', '');
      var t = el('div', 'cv-ds-rt');
      t.appendChild(data('b', 'mono', x.name));
      if (x.serial !== null && x.serial !== undefined) t.appendChild(pill2(tr('serial {0}').replace('{0}', x.serial), 'info', true));
      if (x.aa === false) t.appendChild(pill2('no authority', 'warn'));
      if (x.ms !== null && x.ms !== undefined) t.appendChild(data('span', 'muted small', x.ms + ' ms'));
      w.appendChild(t);
      w.appendChild(data('div', 'mono small muted', (x.ips || []).join('  ·  ') || '–'));
      if (x.error) w.appendChild(data('div', 'small bad', x.error));
      row.appendChild(w);
      nl.appendChild(row);
    });
    nc.appendChild(nl);
    (ns.notes || []).forEach(function (x) { nc.appendChild(data('p', 'small warn-t', tr(x))); });
    panes.ns.appendChild(nc);
    if (o.dnssec && !o.dnssec.error) panes.ns.appendChild(dnssecCard(o.dnssec));
    else if (o.dnssec) panes.ns.appendChild(data('p', 'muted small', o.dnssec.error));
    /* mail */
    var m = o.mail || {};
    if (m.domain && m.domain !== o.name) panes.mail.appendChild(data('p', 'muted small cv-maildom', tr('The mail of {0} - the name itself sends none of its own.').replace('{0}', m.domain)));
    var g3 = el('div', 'cv-tgrid');
    var mc = tcard('mail', 'Mail servers (MX)', 'Where mail for the domain goes - and whether DANE pins their certificates.');
    if (!(o.mx || []).length) mc.appendChild(el('p', 'muted small', 'No MX - mail goes to the address of the name itself, if anywhere.'));
    (o.mx || []).forEach(function (x) {
      var row = el('div', 'cv-ns ok');
      row.appendChild(data('span', 'cv-cc-n', String(x.pref)));
      var w = el('div', '');
      var t = el('div', 'cv-ds-rt');
      t.appendChild(data('b', 'mono', x.null ? '. (no mail)' : x.host));
      if ((m.mx_dane || {})[x.host]) t.appendChild(pill2('DANE', 'good', true));
      w.appendChild(t);
      w.appendChild(data('div', 'mono small muted', (x.ips || []).join('  ·  ') || '–'));
      row.appendChild(w);
      mc.appendChild(row);
    });
    g3.appendChild(mc);
    var judged = function (ic, title, says, x, rows) {
      var c = tcard(ic, title, says);
      x = x || {};
      var h = el('div', 'cv-mailj ' + (x.tone || 'dim'));
      h.appendChild(icon(x.tone === 'good' ? 'check' : x.tone === 'bad' ? 'flag' : 'info', 16));
      h.appendChild(el('span', '', x.says || (x.record ? 'found' : 'not there')));
      c.appendChild(h);
      if (x.record) c.appendChild(data('code', 'cv-mailrec', x.record));
      if (rows) c.appendChild(kv(rows));
      return c;
    };
    var spf = m.spf || {};
    g3.appendChild(judged('shield', 'SPF', 'Which servers may send mail as the domain (RFC 7208).', spf, spf.record ? [['Ends with', spf.all || '–'], ['DNS lookups (its own level)', String(spf.lookups || 0)]] : null));
    var dm = m.dmarc || {};
    g3.appendChild(judged('shield', 'DMARC', 'What receivers do with mail that fails SPF and DKIM (RFC 7489).', dm, dm.record ? [['Policy', dm.policy], ['Subdomains', dm.sp || dm.policy], ['Share', (dm.pct || '100') + ' %'], ['Reports to', dm.rua || '–'], ['Alignment DKIM / SPF', (dm.adkim || 'r') + ' / ' + (dm.aspf || 'r')]] : null));
    var ms = m.mta_sts || {};
    var msr = ms.record ? [['Mode', ms.mode || '–'], ['MX', (ms.mx || []).join(', ') || '–'], ['Max age', ms.max_age ? String(ms.max_age) + ' s' : '–']] : null;
    if (ms.error) (msr = msr || []).push(['Error', ms.error]);
    g3.appendChild(judged('lock', 'MTA-STS', 'Mail to the domain only over TLS with a valid certificate (RFC 8461).', {tone: ms.tone, record: ms.record, says: ms.record ? (ms.mode === 'enforce' ? 'enforced' : ms.mode ? tr('mode {0}').replace('{0}', ms.mode) : 'the policy file could not be read') : 'not there'}, msr));
    g3.appendChild(judged('log', 'TLS-RPT', 'Where senders report TLS failures (RFC 8460).', m.tls_rpt));
    g3.appendChild(judged('star', 'BIMI', 'The brand logo shown by mail clients.', m.bimi));
    var dk = tcard('key', 'DKIM', 'The usual selectors asked - a domain may use others nobody can guess.');
    if (!(m.dkim || []).length) dk.appendChild(el('p', 'muted small', 'None at the usual selectors.'));
    (m.dkim || []).forEach(function (x) {
      var row = el('div', 'cv-ds-rt');
      row.appendChild(data('b', 'mono', x.selector + '._domainkey'));
      row.appendChild(pill2(x.revoked ? 'revoked' : (x.k || 'rsa') + (x.bits ? ' ' + x.bits : ''), x.revoked ? 'warn' : x.bits && x.bits < 1024 ? 'bad' : 'good', true));
      dk.appendChild(row);
    });
    g3.appendChild(dk);
    panes.mail.appendChild(g3);
    /* who holds it */
    var g4 = el('div', 'cv-tgrid');
    var rc2 = tcard('book', 'The registry (RDAP)', rd.url ? tr('Asked: {0}').replace('{0}', rd.url) : 'The registry\'s own answer.');
    if (rd.error) rc2.appendChild(data('p', 'bad small', rd.error));
    else {
      rc2.appendChild(kv([
        ['Domain', rd.unicode && rd.unicode !== rd.name ? rd.name + ' (' + rd.unicode + ')' : rd.name],
        ['Handle', rd.handle],
        ['Registrar', (rd.registrar || {}).name || (rd.registrar || {}).org],
        ['Delegation signed (DS)', yesNo((rd.dnssec || {}).signed)],
        ['WHOIS server', rd.port43]
      ]));
      var sl = el('div', 'cv-chips');
      (rd.status || []).forEach(function (x) { sl.appendChild(pill2(x, /hold|pending delete|redemption/i.test(x) ? 'bad' : /prohibited/i.test(x) ? 'good' : 'info', true)); });
      if ((rd.status || []).length) { rc2.appendChild(el('h5', '', 'State')); rc2.appendChild(sl); }
      var ev = el('div', 'cv-evs');
      (rd.events || []).forEach(function (e) {
        var row = el('div', 'cv-ev');
        row.appendChild(el('span', 'cv-ev-dot'));
        row.appendChild(el('b', '', EV_WORDS[e.action] || e.action));
        row.appendChild(data('span', 'mono small', isoDay(e.date)));
        if (e.actor) row.appendChild(data('span', 'muted small', e.actor));
        ev.appendChild(row);
      });
      if ((rd.events || []).length) { rc2.appendChild(el('h5', '', 'Dates')); rc2.appendChild(ev); }
      if ((rd.nameservers || []).length) {
        rc2.appendChild(el('h5', '', 'Name servers at the registry'));
        var nsl = el('div', 'cv-chips');
        rd.nameservers.forEach(function (n) { nsl.appendChild(pill2(n.name + ((n.ips || []).length ? ' (' + n.ips.join(', ') + ')' : ''), 'info', true)); });
        rc2.appendChild(nsl);
      }
      if (((rd.dnssec || {}).ds || []).length) {
        rc2.appendChild(el('h5', '', 'DS records at the registry'));
        rd.dnssec.ds.forEach(function (x) { rc2.appendChild(data('code', 'cv-mailrec', x.tag + ' ' + x.alg + ' ' + x.digest_type + ' ' + (x.digest || ''))); });
      }
      (rd.notices || []).forEach(function (n) { rc2.appendChild(data('p', 'muted small', (n.title ? n.title + ': ' : '') + n.text)); });
    }
    g4.appendChild(rc2);
    var pc = tcard('people', 'Contacts', 'Every contact the registry shows - the holder, the registrar, admin, tech, abuse. Many registries hide private persons.');
    var ents = rd.entities || [];
    if (!ents.length) pc.appendChild(el('p', 'muted small', 'The registry shows none.'));
    var cw = el('div', 'cv-contacts');
    ents.forEach(function (e) { cw.appendChild(contactCard(e)); });
    pc.appendChild(cw);
    g4.appendChild(pc);
    panes.who.appendChild(g4);
    /* addresses */
    var g5 = el('div', 'cv-tgrid');
    if (!(o.ips || []).length) g5.appendChild(el('p', 'muted small', 'The name has no address.'));
    (o.ips || []).forEach(function (x) {
      var c = tcard('router', x.ip, '');
      var a = x.asn || {};
      var r2 = x.rdap || {};
      c.appendChild(kv([
        ['Reverse name (PTR)', (x.ptr || []).join(', ') || '–'],
        ['Reverse name confirmed', yesNo(x.fcrdns)],
        ['AS', a.asn ? 'AS' + a.asn + (a.as_name ? ' - ' + a.as_name : '') : '–'],
        ['Prefix', a.prefix], ['Country', r2.country || a.cc], ['RIR', a.registry],
        ['Network', r2.name ? r2.name + (r2.handle ? ' (' + r2.handle + ')' : '') : ''],
        ['Range', r2.cidr || r2.range], ['Holder', r2.holder], ['Abuse', r2.abuse],
        r2.error ? ['RDAP', r2.error] : null
      ]));
      var rt = x.routing;
      if (rt) {
        c.appendChild(el('h5', '', 'Routing'));
        var rp = rt.rpki || {};
        var RPKI_TONE = {valid: 'good', unknown: 'warn', 'not-found': 'warn'};
        var rpw = el('span', '');
        if (rt.rpki) rpw.appendChild(pill2(rp.status === 'valid' ? 'valid' : /^invalid/.test(rp.status || '') ? 'INVALID' : rp.status === 'unknown' || rp.status === 'not-found' ? 'no ROA' : (rp.status || 'not known'), RPKI_TONE[rp.status] || (/^invalid/.test(rp.status || '') ? 'bad' : 'dim')));
        else rpw.appendChild(pill2('not known', 'dim'));
        (rp.roas || []).forEach(function (o) { rpw.appendChild(pill2('ROA AS' + o.origin + ' ' + o.prefix + (o.max_length ? '-' + o.max_length : ''), o.validity === 'valid' ? 'info' : 'warn', true)); });
        c.appendChild(kv([
          ['Routed in', rt.prefix ? rt.prefix + (rt.origin ? ' · AS' + rt.origin : '') : ''],
          ['AS holder', rt.as_holder],
          ['RPKI', rpw],
          ['Seen by RIS peers', rt.visibility ? rt.visibility.seen + ' / ' + rt.visibility.total : ''],
          ['First seen', rt.first_seen],
          ['IRR route object', rt.irr && rt.irr.length ? yesNo(rt.irr_match) : pill2('none', 'warn')]
        ]));
        if ((rt.irr || []).length) {
          var il = el('div', 'cv-irr');
          rt.irr.forEach(function (o) {
            var row = el('div', '');
            row.appendChild(data('code', '', o.route));
            row.appendChild(pill2(o.origin || '?', o.origin && rt.origin && o.origin.toUpperCase().replace('AS', '') === rt.origin ? 'good' : 'warn', true));
            row.appendChild(pill2(o.source || '?', 'dim', true));
            if (o.descr) row.appendChild(data('span', 'muted small', o.descr));
            il.appendChild(row);
          });
          c.appendChild(il);
        }
        (rt.errors || []).forEach(function (e) { c.appendChild(data('p', 'muted small', e)); });
      }
      if ((x.dnsbl || []).length) {
        c.appendChild(el('h5', '', 'Block lists (DNSBL)'));
        var bl = el('div', 'cv-chips');
        x.dnsbl.forEach(function (b) {
          var p = pill2(b.list + ' · ' + tr(b.state === 'clean' ? 'not listed' : b.state === 'listed' ? 'LISTED' : b.state === 'refused' ? 'refuses public resolvers' : 'no answer'), b.state === 'clean' ? 'good' : b.state === 'listed' ? 'bad' : 'dim', true);
          if (b.says) p.title = b.says;
          bl.appendChild(p);
        });
        c.appendChild(bl);
      }
      g5.appendChild(c);
    });
    panes.ips.appendChild(g5);
    /* WHOIS */
    var w = o.whois || {};
    var wc = tcard('terminal', 'WHOIS', tr('The raw answer of {0} (port 43) - the registry\'s objects as it writes them.').replace('{0}', w.server || 'whois'));
    if (w.error) wc.appendChild(data('p', 'bad small', w.error));
    if (w.text) wc.appendChild(data('pre', 'cv-whois', w.text));
    panes.whois.appendChild(wc);
    if ((o.errors || []).length) {
      var er = el('div', 'cv-tnote warn');
      er.appendChild(icon('info', 15));
      er.appendChild(data('span', 'small', o.errors.join(' · ')));
      wrap.appendChild(er);
    }
    Object.keys(panes).forEach(function (k) { wrap.appendChild(panes[k]); });
    pane.appendChild(wrap);
  }

  CV.inspect = function (body) { return call(body); };
  CV.csrCard = function (t) { return csrCard(t, null, null); };

  /* ---- the popup ------------------------------------------------------------- */
  function wordsOf(e) { return String((e && e.message) || e || 'it went wrong'); }
  CV.open = function (o) {
    o = o || {};
    var held = {b64: o.data_b64 || '', name: o.filename || '', text: o.text || ''};
    var f = {};
    var ask, show;
    var sending = function (password, keyPassword, button) {
      var body = {filename: held.name || undefined, password: password || undefined, key_password: keyPassword || undefined};
      if (held.b64) body.data_b64 = held.b64; else body.text = held.text;
      if (!held.b64 && !String(held.text || '').trim()) { toast('drop a file or paste its text first', 'bad'); return; }
      if (button) busy(button, true);
      if (f.said) { f.said.className = 'cv-said'; f.said.textContent = tr('Reading it…'); }
      var ticket = modalTicket();
      call(body).then(function (ans) {
        if (!modalStill(ticket)) return;
        held.password = password;
        if (ans.password && ans.password.needed && !ans.things.length) { ask(ans); return; }
        show(ans);
      }).catch(function (e) {
        if (!modalStill(ticket)) return;
        if (button) busy(button, false);
        if (f.said) { f.said.className = 'cv-said bad'; f.said.textContent = wordsOf(e); } else toast(wordsOf(e), 'bad');
      });
    };
    var pwRow = function (ans, inside) {
      var box = el('div', 'cv-pw' + (ans.password.wrong ? ' wrong' : ''));
      var t = el('div', 'cv-pw-t');
      t.appendChild(icon('lock', 18));
      var w = el('div', '');
      w.appendChild(el('b', '', ans.password.wrong ? 'The password is wrong' : (inside ? 'Give the password to see everything' : 'The file is locked')));
      arr(ans.password.words).forEach(function (x) { w.appendChild(el('div', 'small', x)); });
      t.appendChild(w);
      box.appendChild(t);
      var row = el('div', 'cv-pw-row');
      var pw = secretBox('', 'the password of the file', 'mono');
      pw.autocomplete = 'off';
      var kp = secretBox('', 'the key’s own password, if it has another', 'mono');
      kp.autocomplete = 'off';
      var go = cmdButton('Open it', 'lock', 'primary');
      go.onclick = function () { sending(pw.value, kp.value, go); };
      [pw, kp].forEach(function (i) { i.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); go.click(); } }); });
      row.appendChild(pw);
      if (ans.format === 'jks' || ans.format === 'jceks') row.appendChild(kp);
      row.appendChild(go);
      box.appendChild(row);
      setTimeout(function () { try { pw.focus(); } catch (e) { } }, 0);
      return box;
    };
    /* the administration's dropZone (certs.js) where the page has none - the enrolment pages */
    var ownDrop = function (words, got) {
      var box = el('div', 'drop ct-drop');
      box.tabIndex = 0;
      box.setAttribute('role', 'button');
      var ic = el('span', 'ct-drop-ic');
      ic.innerHTML = iconMarkup('import', 22);
      box.appendChild(ic);
      var w = el('span', '', words);
      box.appendChild(w);
      var input = document.createElement('input');
      input.type = 'file';
      input.hidden = true;
      box.appendChild(input);
      var take = function (list) { var files = Array.prototype.slice.call(list || []); if (files.length) got(files); };
      box.onclick = function (e) { if (e.target !== input) input.click(); };
      box.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } };
      input.onchange = function () { take(input.files); input.value = ''; };
      ['dragenter', 'dragover'].forEach(function (n) { box.addEventListener(n, function (e) { e.preventDefault(); box.classList.add('over'); }); });
      ['dragleave', 'drop'].forEach(function (n) {
        box.addEventListener(n, function (e) {
          e.preventDefault();
          box.classList.remove('over');
          if (n === 'drop' && e.dataTransfer) take(e.dataTransfer.files);
        });
      });
      box._words = w;
      return box;
    };
    var form = function (ans) {
      modal(o.title || 'Show a certificate', function (body) {
        var page = el('div', 'cv-page cv-ask');
        var lead = el('p', 'note', 'Any certificate, chain, request, CRL, key or keystore - PEM, CRT, CER, DER, P7B/P7C, PFX/P12, JKS, JCEKS, CSR, CRL, KEY, base64 or a ZIP of them. It is read and shown; nothing is kept and nothing changes. A private key is only described, never shown.');
        page.appendChild(lead);
        f.pw = el('div', 'cv-pwhost');
        if (ans) f.pw.appendChild(pwRow(ans, false));
        page.appendChild(f.pw);
        var cols = el('div', 'cv-ask-cols');
        var dz = (window.ACME_CERTS && window.ACME_CERTS.dropZone) ? window.ACME_CERTS.dropZone : ownDrop;
        var take = function (files) {
          var file = files[0];
          var r = new FileReader();
          r.onload = function () {
            var s = String(r.result || '');
            held.b64 = s.slice(s.indexOf(',') + 1);
            held.name = file.name;
            held.text = '';
            f.ta.value = '';
            f.drop._words.textContent = file.name + ' · ' + file.size + ' B';
            noI18n(f.drop._words);
            f.drop.classList.add('has');
            sending('', '', f.go);
          };
          r.onerror = function () { toast('the file could not be read', 'bad'); };
          r.readAsDataURL(file);
        };
        f.drop = dz ? dz('Drop the file here, or press to choose it', take, '', false) : el('div');
        f.drop.classList.add('cv-drop');
        var left = el('div', 'cv-ask-l');
        left.appendChild(f.drop);
        cols.appendChild(left);
        var right = el('div', 'cv-ask-r');
        right.appendChild(el('label', 'small muted', 'or paste it here'));
        f.ta = el('textarea', 'mono cv-paste');
        f.ta.rows = 9;
        f.ta.spellcheck = false;
        f.ta.placeholder = '-----BEGIN CERTIFICATE-----';
        f.ta.value = held.text || '';
        f.ta.addEventListener('input', function () {
          held.text = f.ta.value;
          if (f.ta.value.trim()) { held.b64 = ''; held.name = ''; f.drop.classList.remove('has'); }
        });
        right.appendChild(f.ta);
        cols.appendChild(right);
        page.appendChild(cols);
        /* or from the network (1.0.156): what a server serves, or a file at an address - a
           certificate administrator's (it makes acme connect where it is told) */
        var role = (typeof ME === 'object' && ME && ME.role) || '';
        /* the enrolment pages say it themselves (CV.mayOnline: the setting portal_cert_view_online) */
        if (typeof CV.mayOnline === 'boolean' ? CV.mayOnline : (role === 'fulladmin' || role === 'certadmin' || role === 'tokenadmin')) {
          var on = el('div', 'cv-online');
          var oh = el('div', 'cv-online-h');
          oh.appendChild(icon('globe', 16));
          oh.appendChild(el('b', '', 'or fetch it from the network'));
          on.appendChild(oh);
          f.what = held.what || 'served';
          var segw = el('div', 'cv-online-seg');
          [['served', 'What a server serves', 'TLS handshake - the whole chain it sends'], ['file', 'A file at an address', 'http(s) - a certificate, a chain, a CRL']].forEach(function (x) {
            var bt = el('button', 'cv-oseg' + (f.what === x[0] ? ' on' : ''));
            bt.type = 'button';
            bt.dataset.v = x[0];
            bt.appendChild(el('b', '', x[1]));
            bt.appendChild(el('span', '', x[2]));
            bt.onclick = function () {
              f.what = x[0];
              held.what = x[0];
              segw.querySelectorAll('.cv-oseg').forEach(function (y) { y.classList.toggle('on', y === bt); });
              f.target.placeholder = f.what === 'served' ? 'www.example.com or www.example.com:8443' : 'https://pki.example.com/ca.crt';
              f.sniRow.hidden = f.what !== 'served';
            };
            segw.appendChild(bt);
          });
          on.appendChild(segw);
          var orow = el('div', 'cv-online-row');
          f.target = el('input', 'mono cv-online-t');
          f.target.type = 'text';
          f.target.id = 'cv-online-target';
          f.target.spellcheck = false;
          f.target.autocomplete = 'off';
          f.target.placeholder = f.what === 'served' ? 'www.example.com or www.example.com:8443' : 'https://pki.example.com/ca.crt';
          f.target.value = held.target || '';
          orow.appendChild(f.target);
          f.sniRow = el('div', 'cv-online-sni');
          f.sni = el('input', 'mono');
          f.sni.type = 'text';
          f.sni.spellcheck = false;
          f.sni.placeholder = tr('the name asked for (SNI) - empty: the address');
          f.sni.value = held.sni || '';
          f.sniRow.appendChild(f.sni);
          f.sniRow.hidden = f.what !== 'served';
          orow.appendChild(f.sniRow);
          var fetchB = cmdButton('Fetch it', 'download', '');
          fetchB.id = 'cv-online-go';
          var fetchIt = function () {
            var t = f.target.value.trim();
            if (!t) { toast(f.what === 'served' ? 'the address of the server first' : 'the address of the file first', 'bad'); return; }
            held.target = t;
            held.sni = f.sni.value.trim();
            busy(fetchB, true);
            if (f.said) { f.said.className = 'cv-said'; f.said.textContent = tr('Asking…'); }
            var ticket = modalTicket();
            var capi = CV.capi || (window.ACME_CERTS && window.ACME_CERTS.api);
            var body = {what: f.what, target: t, sni: held.sni || undefined};
            (capi ? capi('certs/inspect_online', body, 60) : api('certs/inspect_online', body, 60)).then(function (ans) {
              if (!modalStill(ticket)) return;
              show(ans);
            }).catch(function (e) {
              if (!modalStill(ticket)) return;
              busy(fetchB, false);
              if (f.said) { f.said.className = 'cv-said bad'; f.said.textContent = wordsOf(e); } else toast(wordsOf(e), 'bad');
            });
          };
          fetchB.onclick = fetchIt;
          [f.target, f.sni].forEach(function (i) { i.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); fetchIt(); } }); });
          orow.appendChild(fetchB);
          on.appendChild(orow);
          page.appendChild(on);
        }
        f.said = el('div', 'cv-said');
        page.appendChild(f.said);
        body.appendChild(page);
      }, [{words: 'Close', close: true},
          {words: 'Show it', cls: 'primary', icon: 'eye', go: function (b) { f.go = b; sending(held.password || '', '', b); }}], 'certview');
      f.go = $('modal-foot') && $('modal-foot').querySelector('.btn.primary');
    };
    ask = function (ans) {
      if (!f.pw || !document.body.contains(f.pw)) { form(ans); return; }
      if (f.go) busy(f.go, false);
      if (f.said) { f.said.textContent = ''; }
      clear(f.pw);
      f.pw.appendChild(pwRow(ans, false));
    };
    show = function (ans) {
      var t0 = ans.things.filter(function (t) { return t.kind === 'cert'; })[0] || ans.things[0];
      var title = (o.title || 'Show a certificate');
      modal(title, function (body) {
        var before = null;
        if (ans.password && ans.password.needed) before = pwRow(ans, true);
        if (ans.online) {
          var ol = ans.online;
          var box = el('div', 'cv-onl ' + (ol.what === 'served' ? (ol.trusted === false ? 'bad' : ol.trusted ? 'ok' : 'dim') : 'info'));
          box.appendChild(icon(ol.what === 'served' ? 'globe' : 'download', 18));
          var w = el('div', 'cv-onl-w');
          if (ol.what === 'served') {
            var hd = el('b', '');
            hd.appendChild(document.createTextNode(tr('Served by') + ' '));
            hd.appendChild(data('span', 'mono', ol.host + ':' + ol.port + (ol.sni && ol.sni !== ol.host ? ' (SNI ' + ol.sni + ')' : '')));
            w.appendChild(hd);
            var ln = el('div', 'small');
            ln.appendChild(data('span', '', [ol.tls, ol.cipher].filter(Boolean).join(' · ') + ' · '));
            ln.appendChild(el('span', '', tr('{0} certificates sent').replace('{0}', ol.sent) + (ol.whole_chain ? '' : ' - ' + tr('only the leaf is known here'))));
            w.appendChild(ln);
            var tw = el('div', 'small');
            if (ol.trusted === true) tw.appendChild(el('span', 'ok', 'Trusted here for the name asked.'));
            else if (ol.trusted === false) { tw.appendChild(el('span', 'bad', 'Not trusted here: ')); tw.appendChild(data('span', '', ol.why)); }
            else tw.appendChild(el('span', 'muted', 'Whether it is trusted was not asked (no name).'));
            w.appendChild(tw);
          } else {
            var hf = el('b', '');
            hf.appendChild(document.createTextNode(tr('Fetched from') + ' '));
            hf.appendChild(data('span', 'mono', ol.url));
            w.appendChild(hf);
            w.appendChild(data('div', 'small muted', [ol.type, Math.max(1, Math.round(ol.size / 1024)) + ' kB'].filter(Boolean).join(' · ')));
          }
          box.appendChild(w);
          var wrap = el('div', '');
          wrap.appendChild(box);
          if (before) wrap.appendChild(before);
          before = wrap;
        }
        if (ans.online && ans.online.what === 'served') {
          var tabs = el('div', 'cv-tabs');
          var pCert = el('div', 'cv-tabpane');
          var pSrv = el('div', 'cv-tabpane');
          pSrv.hidden = true;
          var pDom = el('div', 'cv-tabpane');
          pDom.hidden = true;
          var domName = ans.online.sni || (/^[0-9.]+$|:/.test(ans.online.host || '') ? '' : ans.online.host);
          var mk = function (key, words, ic, pane) {
            var t = el('button', 'cv-tab' + (key === 'cert' ? ' on' : ''));
            t.type = 'button';
            t.dataset.tab = key;
            t.appendChild(icon(ic, 15));
            t.appendChild(el('span', '', words));
            t.onclick = function () {
              tabs.querySelectorAll('.cv-tab').forEach(function (x) { x.classList.toggle('on', x === t); });
              pCert.hidden = key !== 'cert';
              pSrv.hidden = key !== 'server';
              pDom.hidden = key !== 'domain';
              if (key === 'server' && !pSrv._done) { pSrv._done = true; CV.serverTest(pSrv, ans.online); }
              if (key === 'domain' && !pDom._done) { pDom._done = true; CV.domainInfo(pDom, domName); }
            };
            return t;
          };
          tabs.appendChild(mk('cert', 'The certificate', 'lock', pCert));
          var st = mk('server', 'The server - a TLS test', 'shield', pSrv);
          tabs.appendChild(st);
          if (domName) tabs.appendChild(mk('domain', 'The domain - DNS and WHOIS', 'globe', pDom));
          body.appendChild(tabs);
          body.appendChild(pCert);
          body.appendChild(pSrv);
          body.appendChild(pDom);
          CV.render(pCert, ans, {before: before});
        } else CV.render(body, ans, {before: before});
      }, [{words: 'Show another', icon: 'refresh', left: true, go: function () { held = {b64: '', name: '', text: ''}; f = {}; form(null); }},
          {words: 'Close', close: true, cls: 'primary'}], 'certview');
      var tt = $('modal-title');
      if (tt && t0) { clear(tt); tt.appendChild(document.createTextNode(tr(title) + ' · ')); tt.appendChild(data('span', '', t0.cn || t0.subject_dn || t0.issuer_cn || held.name || '')); }
    };
    var open = function () {
      if (held.b64 || String(held.text || '').trim()) {
        modal(o.title || 'Show a certificate', function (b) {
          var w = el('div', 'cv-wait');
          w.appendChild(icon('clock', 28));
          w.appendChild(el('p', '', 'Reading it…'));
          b.appendChild(w);
        }, [{words: 'Close', close: true}], 'certview');
        f.said = null;
        sending(o.password || '', '', null);
      } else form(null);
    };
    if ($('modal') && !$('modal').hidden) modalOver(open, o.back); else open();
  };
  function tr(words) {
    try { var got = typeof i18nText === 'function' ? i18nText(words) : null; return got || words; }
    catch (e) { return words; }
  }
  CV.tr = tr;
  CV.when = when;
  CV.keyLine = keyLine;
  CV.EKU = EKU;
})();
