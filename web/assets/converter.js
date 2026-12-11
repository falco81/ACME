/* The converter (1.0.170): any certificate, chain, key or keystore into any other format -
   PEM, DER, PKCS#7, PKCS#12 / PFX, JKS, PKCS#1 / PKCS#8 / SEC1 keys, requests. Read and
   written by acme (acmelib/certs/api_convert.py), nothing kept. The administration
   (Certificates → Convert) and the enrolment pages (Tools) share it; drawn as Show a
   certificate (certview.css).

   window.ACME_CONVERTER.open({call: function (body) -> Promise}) */
(function () {
  'use strict';
  var V = window.ACME_CONVERTER = window.ACME_CONVERTER || {};
  var OWN = {cert: '<rect x="3.5" y="4" width="17" height="12" rx="2"/><path d="M7.5 8h9M7.5 11h5"/>',
    swap: '<path d="M7 4 3 8l4 4"/><path d="M3 8h14"/><path d="M17 20l4-4-4-4"/><path d="M21 16H7"/>',
    box: '<path d="M3.5 7.5 12 3l8.5 4.5v9L12 21l-8.5-4.5z"/><path d="M3.5 7.5 12 12l8.5-4.5M12 12v9"/>',
    request: '<path d="M6 3.5h8l4 4v13H6z"/><path d="M14 3.5v4h4M9 12h6M9 15.5h6"/>'};
  Object.keys(OWN).forEach(function (k) { if (typeof ICONS !== 'undefined' && !ICONS[k]) ICONS[k] = OWN[k]; });
  var GROUPS = [['cert', 'The certificate', 'cert', 'info'], ['ca', 'Its certificate authority', 'shield', 'violet'],
    ['box', 'Containers with the key', 'box', 'warn'], ['key', 'The private key', 'key', 'crit'],
    ['csr', 'The request (CSR)', 'request', 'ok']];
  var WORDS = {
    'fullchain-pem': ['Full chain', 'PEM', 'The certificate and its chain - nginx, Apache, most servers.'],
    'cert-pem': ['Certificate', 'PEM', 'The certificate alone, as text (.crt).'],
    'cert-der': ['Certificate', 'DER', 'Binary (.cer) - what Windows opens with a double click.'],
    'chain-pem': ['Chain', 'PEM', 'Only the authorities above it, nearest first.'],
    'p7b': ['Certificate and chain', 'P7B', 'PKCS#7, binary - Windows, IIS, Java.'],
    'p7b-pem': ['Certificate and chain', 'P7B PEM', 'PKCS#7 as text (BEGIN PKCS7).'],
    'root-pem': ['Root CA', 'PEM', 'The authority at the top, as text.'],
    'root-der': ['Root CA', 'DER', 'The same, binary (.cer).'],
    'intermediate-pem': ['Intermediate CA', 'PEM', 'The authorities between it and the root.'],
    'pfx': ['PKCS#12', 'PFX', 'Certificate, chain and key in one file locked with a password - modern (AES-256).'],
    'p12-legacy': ['PKCS#12 legacy', 'PFX', 'For old systems: Windows Server 2016 and older, old Java, appliances (3DES).'],
    'jks': ['Java keystore', 'JKS', 'Tomcat and other Java servers.'],
    'combined-pem': ['Key and full chain', 'PEM', 'All in one text file - HAProxy, some appliances.'],
    'key-pem': ['Private key', 'PKCS#8', 'BEGIN PRIVATE KEY - what most software takes.'],
    'key-pem-enc': ['Private key, locked', 'PKCS#8', 'Encrypted with a password (AES-256).'],
    'key-traditional': ['Private key', 'PKCS#1 / SEC1', 'BEGIN RSA / EC PRIVATE KEY - older software.'],
    'key-rsa': ['Private key', 'PKCS#1', 'BEGIN RSA PRIVATE KEY - RSA keys only.'],
    'key-der': ['Private key', 'DER', 'PKCS#8, binary.'],
    'csr-pem': ['Request', 'PEM', 'BEGIN CERTIFICATE REQUEST.'],
    'csr-der': ['Request', 'DER', 'Binary.']};
  var FMT = {pem: 'PEM', der: 'DER', pkcs7: 'PKCS#7', pkcs12: 'PKCS#12', jks: 'JKS', jceks: 'JCEKS',
    zip: 'ZIP', csr: 'CSR', crl: 'CRL', pkcs8: 'PKCS#8', 'pkcs8-encrypted': 'PKCS#8 (locked)',
    pkcs1: 'PKCS#1', sec1: 'SEC1', base64: 'base64'};

  function data(kind, cls, text) { return noI18n(el(kind, cls, text)); }
  function tr(w) { try { return (typeof i18nText === 'function' && i18nText(w)) || w; } catch (e) { return w; } }
  function icon(key, size, cls) {
    var s = el('span', cls || 'cv-ic');
    s.innerHTML = iconMarkup(key, size || 16);
    return s;
  }
  function saveB64(d) {
    var bin = atob(d.data_b64), u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([u], {type: d.mime || 'application/octet-stream'}));
    a.download = d.filename || 'converted';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
  }

  V.open = function (o) {
    o = o || {};
    var held = {b64: '', name: '', text: ''};
    var f = {};
    modal('Convert', function (body) {
      body.classList.add('cvt');
      var head = el('div', 'cv-head');
      head.appendChild(icon('swap', 24, 'cv-head-ic'));
      var hw = el('div', 'cv-head-w');
      hw.appendChild(el('h3', 'cv-head-t', 'Any format into any other'));
      hw.appendChild(el('span', 'muted small', 'PEM, DER, P7B, PFX / P12, JKS, JCEKS, keys and requests - read and written here, nothing kept. A private key goes back only in the file you take.'));
      head.appendChild(hw);
      body.appendChild(head);
      /* 1 - what to convert */
      var step1 = el('section', 'cv-card cvt-step');
      step1.appendChild(stepHead(1, 'What you have', 'upload'));
      var drop = el('label', 'cvt-drop');
      var inp = document.createElement('input');
      inp.type = 'file';
      inp.hidden = true;
      drop.appendChild(inp);
      drop.appendChild(icon('upload', 26, 'cvt-drop-ic'));
      f.dropWords = el('b', '', 'Drop a file here, or click to pick one');
      drop.appendChild(f.dropWords);
      drop.appendChild(el('span', 'muted small', '.pem .crt .cer .der .key .p7b .pfx .p12 .jks .zip …'));
      step1.appendChild(drop);
      f.text = el('textarea', 'cg-mono');
      f.text.rows = 4;
      f.text.placeholder = '-----BEGIN CERTIFICATE-----\n… or paste it here';
      step1.appendChild(f.text);
      f.inPw = el('input');
      f.inPw.type = 'password';
      f.inPw.autocomplete = 'off';
      f.inPw.placeholder = 'only for a locked file (PFX, JKS, an encrypted key)';
      step1.appendChild(formField('Its password', f.inPw, ''));
      var readB = cmdButton('Read it', 'search', 'primary');
      var row1 = el('div', 'btnrow');
      row1.appendChild(readB);
      step1.appendChild(row1);
      body.appendChild(step1);
      /* 2 - what it holds, 3 - what to make */
      f.found = el('div', 'cvt-found');
      f.found.hidden = true;
      body.appendChild(f.found);
      f.out = el('section', 'cv-card cvt-step');
      f.out.hidden = true;
      body.appendChild(f.out);
      function take(file) {
        if (!file) return;
        if (file.size > 6 * 1024 * 1024) { toast('a file of 6 MB at most', 'bad'); return; }
        var r = new FileReader();
        r.onload = function () {
          held.b64 = String(r.result).replace(/^data:[^,]*,/, '');
          held.name = file.name;
          held.text = '';
          f.text.value = '';
          f.dropWords.textContent = file.name;
          drop.classList.add('has');
          read();
        };
        r.readAsDataURL(file);
      }
      inp.addEventListener('change', function () { take(inp.files && inp.files[0]); });
      ['dragenter', 'dragover'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
      ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
      drop.addEventListener('drop', function (e) { take(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]); });
      f.text.addEventListener('input', function () {
        if (f.text.value.trim()) { held.b64 = ''; held.name = ''; drop.classList.remove('has'); f.dropWords.textContent = tr('Drop a file here, or click to pick one'); }
      });
      function source() {
        var b = held.b64 ? {data_b64: held.b64, filename: held.name} : {text: f.text.value};
        if (f.inPw.value) b.password = f.inPw.value;
        return b;
      }
      function read() {
        if (!held.b64 && !f.text.value.trim()) { toast('drop a file or paste its text', 'bad'); return; }
        busy(readB, true);
        o.call(source()).then(function (d) { found(d); }).catch(function (e) { toast(String(e.message || e), 'bad'); })
          .then(function () { busy(readB, false); });
      }
      readB.onclick = read;
      function found(d) {
        clear(f.found);
        f.found.hidden = false;
        var c = el('div', 'cvt-sum');
        c.appendChild(icon(d.needs_password ? 'lock' : 'check', 18, 'cvt-sum-ic' + (d.needs_password ? ' warn' : '')));
        var w = el('div', 'cv-head-w');
        w.appendChild(d.cn ? data('b', '', d.cn) : el('b', '', d.key ? 'A private key' : (d.csrs ? 'A request' : 'Read')));
        var tags = el('div', 'cv-head-s');
        tags.appendChild(data('span', 'tag info', FMT[d.format] || String(d.format || '').toUpperCase()));
        if (d.certs) tags.appendChild(el('span', 'tag dim', d.certs + ' ' + tr(d.certs === 1 ? 'certificate' : 'certificates')));
        if (d.key) tags.appendChild(data('span', 'tag warn', tr('private key') + ' ' + String(d.key_type || '').toUpperCase()));
        if (d.csrs) tags.appendChild(el('span', 'tag ok', 'request'));
        if (d.issuer) tags.appendChild(data('span', 'tag violet', d.issuer));
        if (d.needs_password) tags.appendChild(el('span', 'tag crit', 'locked - give its password'));
        w.appendChild(tags);
        (d.notes || []).slice(0, 4).forEach(function (n) { w.appendChild(data('span', 'muted small', n)); });
        c.appendChild(w);
        f.found.appendChild(c);
        offer(d);
      }
      function offer(d) {
        clear(f.out);
        f.out.hidden = false;
        f.out.appendChild(stepHead(2, 'What to make of it', 'swap'));
        var pick = null;
        var pw = el('input');
        pw.type = 'password';
        pw.autocomplete = 'new-password';
        pw.placeholder = 'a password for the new file';
        var pwF = formField('Its password', pw, 'PFX and the locked key: 4 characters at least; JKS: 6.');
        pwF.hidden = true;
        var go = cmdButton('Convert and download', 'download', 'primary');
        go.disabled = true;
        GROUPS.forEach(function (g) {
          var items = (d.offer || []).filter(function (x) { return x.group === g[0]; });
          if (!items.length || !items.some(function (x) { return x.ok; })) return;
          var sec = el('div', 'cvt-grp ' + g[3]);
          var gh = el('div', 'cvt-grp-h');
          gh.appendChild(icon(g[2], 15, 'cvt-grp-ic'));
          gh.appendChild(el('b', '', g[1]));
          sec.appendChild(gh);
          var tiles = el('div', 'cvt-tiles');
          items.forEach(function (x) {
            var wd = WORDS[x.format] || [x.format, '', ''];
            var t = el('button', 'cvt-tile');
            t.type = 'button';
            t.disabled = !x.ok;
            var top = el('div', 'cvt-tile-t');
            top.appendChild(el('b', '', wd[0]));
            top.appendChild(data('span', 'tag', wd[1]));
            t.appendChild(top);
            t.appendChild(el('span', 'muted small', x.ok ? wd[2] : x.why));
            t.appendChild(data('span', 'cvt-ext', x.ext));
            t.onclick = function () {
              Array.prototype.forEach.call(f.out.querySelectorAll('.cvt-tile.on'), function (n) { n.classList.remove('on'); });
              t.classList.add('on');
              pick = x;
              pwF.hidden = !x.password;
              go.disabled = false;
            };
            tiles.appendChild(t);
          });
          sec.appendChild(tiles);
          f.out.appendChild(sec);
        });
        f.out.appendChild(pwF);
        var row = el('div', 'btnrow');
        row.appendChild(go);
        f.out.appendChild(row);
        go.onclick = function () {
          if (!pick) return;
          var b = source();
          b.to = pick.format;
          if (pick.password) b.out_password = pw.value;
          busy(go, true);
          o.call(b).then(function (r) {
            saveB64(r);
            toast(tr('downloaded') + ': ' + r.filename, 'good');
          }).catch(function (e) { toast(String(e.message || e), 'bad'); }).then(function () { busy(go, false); });
        };
      }
    }, [{words: 'Close', close: true}], 'large');
  };
  function stepHead(n, words, iconKey) {
    var h = el('h4', 'cv-card-h cvt-step-h');
    h.appendChild(data('span', 'cvt-n', String(n)));
    h.appendChild(icon(iconKey, 15));
    h.appendChild(el('span', '', words));
    return h;
  }
})();
