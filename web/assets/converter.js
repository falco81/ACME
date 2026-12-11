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
    request: '<path d="M6 3.5h8l4 4v13H6z"/><path d="M14 3.5v4h4M9 12h6M9 15.5h6"/>',
    eye: '<path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>'};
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
    'pfx': ['PKCS#12', 'PFX', 'Certificate, chain and key in one file - with a password or without one; modern (AES-256).'],
    'p12': ['PKCS#12', 'P12', 'The same PKCS#12 as .pfx, with the ending .p12 - macOS, Linux, Java, phones.'],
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

  function words(v) {
    if (v == null) return '';
    if (typeof v === 'object') return v.CN || v.commonName || Object.keys(v).map(function (k) { return k + '=' + v[k]; }).join(', ');
    return String(v);
  }
  function pwBox(input) {
    var w = el('div', 'cg-pw');
    w.appendChild(input);
    var eye = el('button', 'cg-eye');
    eye.type = 'button';
    eye.title = 'Show the password';
    eye.appendChild(icon('eye', 15));
    eye.onclick = function () { input.type = input.type === 'password' ? 'text' : 'password'; };
    w.appendChild(eye);
    return w;
  }
  function labelled(words, box, says, input) {
    var w = el('div', 'cg-f');
    var l = el('label', 'cg-l', words);
    if (input) { if (!input.id) input.id = 'cvt-' + Math.random().toString(36).slice(2, 9); l.htmlFor = input.id; }
    w.appendChild(l);
    w.appendChild(box);
    if (says) w.appendChild(el('span', 'cg-s', says));
    return w;
  }

  V.open = function (o) {
    o = o || {};
    var held = {b64: '', name: '', text: '', many: null};
    var f = {};
    modal('Convert', function (body) {
      body.classList.add('cg', 'cvt');
      var head = el('div', 'cg-hero');
      head.appendChild(icon('swap', 24, 'cg-hero-ic'));
      var hw = el('div', 'cg-hero-w');
      hw.appendChild(el('h3', 'cg-hero-t', 'Any format into any other'));
      hw.appendChild(el('span', 'cg-hero-s', 'Read and written here, nothing kept. A private key goes back only in the file you take.'));
      var pills = el('div', 'cg-pills');
      ['PEM', 'DER', 'P7B', 'PFX / P12', 'JKS', 'PKCS#8', 'PKCS#1', 'CSR'].forEach(function (p) { pills.appendChild(data('span', 'cg-pill', p)); });
      hw.appendChild(pills);
      head.appendChild(hw);
      body.appendChild(head);
      /* 1 - what to convert */
      var step1 = el('section', 'cv-card cvt-step');
      step1.appendChild(stepHead(1, 'What you have', 'upload'));
      var drop = el('label', 'cvt-drop');
      var inp = document.createElement('input');
      inp.type = 'file';
      inp.multiple = true;
      inp.hidden = true;
      drop.appendChild(inp);
      drop.appendChild(icon('upload', 22, 'cvt-drop-ic'));
      var dw = el('div', 'cvt-drop-w');
      f.dropWords = el('b', '', 'Drop files here, or click to pick them');
      dw.appendChild(f.dropWords);
      dw.appendChild(el('span', 'cg-s', '.pem .crt .cer .der .key .p7b .pfx .p12 .jks .zip - 6 MB at most'));
      dw.appendChild(el('span', 'cg-s', 'Several at once too - the certificate, its key and its CA each in its own file are read as one.'));
      drop.appendChild(dw);
      step1.appendChild(drop);
      var or = el('div', 'cvt-or');
      or.appendChild(el('span', '', 'or paste its text'));
      step1.appendChild(or);
      f.text = el('textarea', 'cg-mono');
      f.text.rows = 3;
      f.text.spellcheck = false;
      f.text.placeholder = '-----BEGIN CERTIFICATE-----\nMIIF…';
      step1.appendChild(f.text);
      f.inPw = el('input');
      f.inPw.type = 'password';
      f.inPw.autocomplete = 'off';
      f.inPw.placeholder = 'only for a locked file (PFX, JKS, an encrypted key)';
      var row1 = el('div', 'cvt-row');
      var pwf = labelled('Its password', pwBox(f.inPw), '', f.inPw);
      row1.appendChild(pwf);
      var readB = cmdButton('Read it', 'search', 'primary');
      row1.appendChild(readB);
      step1.appendChild(row1);
      body.appendChild(step1);
      /* what it holds, what to make */
      f.found = el('div', 'cvt-found');
      f.found.hidden = true;
      body.appendChild(f.found);
      f.out = el('section', 'cv-card cvt-step');
      f.out.hidden = true;
      body.appendChild(f.out);
      function take(list) {
        var files = Array.prototype.slice.call(list || []);
        if (!files.length) return;
        if (files.length > 12) { toast('12 files at most at once', 'bad'); return; }
        var size = files.reduce(function (a, x) { return a + x.size; }, 0);
        if (size > 6 * 1024 * 1024) { toast('6 MB at most together', 'bad'); return; }
        var got = new Array(files.length), left = files.length;
        files.forEach(function (file, i) {
          var r = new FileReader();
          r.onload = function () {
            got[i] = {data_b64: String(r.result).replace(/^data:[^,]*,/, ''), filename: file.name};
            if (--left) return;
            held.b64 = got.length === 1 ? got[0].data_b64 : '';
            held.name = got.length === 1 ? got[0].filename : '';
            held.many = got.length > 1 ? got : null;
            f.text.value = '';
            f.dropWords.textContent = got.length === 1 ? got[0].filename
              : got.map(function (x) { return x.filename; }).join(' + ');
            noI18n(f.dropWords);
            drop.classList.add('has');
            read();
          };
          r.readAsDataURL(file);
        });
      }
      inp.addEventListener('change', function () { take(inp.files); inp.value = ''; });
      ['dragenter', 'dragover'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
      ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
      drop.addEventListener('drop', function (e) { take(e.dataTransfer && e.dataTransfer.files); });
      f.text.addEventListener('input', function () {
        if (f.text.value.trim()) { held.b64 = ''; held.name = ''; held.many = null; drop.classList.remove('has'); f.dropWords.textContent = tr('Drop files here, or click to pick them'); }
      });
      function source() {
        var b = held.many ? {files: held.many} : held.b64 ? {data_b64: held.b64, filename: held.name} : {text: f.text.value};
        if (f.inPw.value) b.password = f.inPw.value;
        return b;
      }
      function read() {
        if (!held.many && !held.b64 && !f.text.value.trim()) { toast('drop a file or paste its text', 'bad'); return; }
        busy(readB, true);
        o.call(source()).then(function (d) { found(d); }).catch(function (e) { toast(String(e.message || e), 'bad'); })
          .then(function () { busy(readB, false); });
      }
      readB.onclick = read;
      function found(d) {
        clear(f.found);
        f.found.hidden = false;
        var c = el('div', 'cvt-sum' + (d.needs_password ? ' warn' : ''));
        c.appendChild(icon(d.needs_password ? 'lock' : 'check', 18, 'cvt-sum-ic'));
        var w = el('div', 'cvt-sum-w');
        w.appendChild(d.cn ? data('b', 'cvt-sum-t', d.cn) : el('b', 'cvt-sum-t', d.key ? 'A private key' : (d.csrs ? 'A request' : 'Read')));
        var tags = el('div', 'cvt-tags');
        function tag(cls, k, v, raw) {
          var x = el('span', 'cvt-tag ' + cls);
          if (k) x.appendChild(el('small', '', k));
          x.appendChild(raw ? data('b', '', v) : el('b', '', v));
          tags.appendChild(x);
        }
        tag('info', 'Format', FMT[d.format] || String(d.format || '').toUpperCase(), true);
        if (d.files > 1) tag('info', 'Files', String(d.files), true);
        if (d.certs) tag('dim', 'Certificates', String(d.certs), true);
        if (d.key) tag('warn', 'Key', String(d.key_type || '').toUpperCase(), true);
        if (d.csrs) tag('ok', '', 'request');
        if (words(d.issuer)) tag('violet', 'Issuer', words(d.issuer), true);
        if (d.not_after) tag('dim', 'Valid until', new Date(Number(d.not_after) * 1000).toLocaleDateString(), true);
        if (d.needs_password) tag('crit', '', 'locked - give its password');
        w.appendChild(tags);
        (d.notes || []).slice(0, 4).forEach(function (n) { w.appendChild(data('span', 'cg-s', words(n))); });
        c.appendChild(w);
        f.found.appendChild(c);
        if (d.needs_password) { f.out.hidden = true; try { f.inPw.focus(); } catch (e) { } return; }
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
        var pw2 = el('input');
        pw2.type = 'password';
        pw2.autocomplete = 'new-password';
        pw2.placeholder = 'the same once more';
        GROUPS.forEach(function (g) {
          var items = (d.offer || []).filter(function (x) { return x.group === g[0]; });
          if (!items.length || !items.some(function (x) { return x.ok; })) return;
          var sec = el('div', 'cvt-grp ' + g[3]);
          var gh = el('div', 'cvt-grp-h');
          gh.appendChild(icon(g[2], 14, 'cv-ic cvt-grp-ic'));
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
            if (wd[1]) top.appendChild(data('span', 'cvt-fmt', wd[1]));
            t.appendChild(top);
            t.appendChild(el('span', 'cvt-tile-s', x.ok ? wd[2] : x.why));
            if (x.ext) t.appendChild(data('span', 'cvt-ext', x.ext));
            t.onclick = function () {
              Array.prototype.forEach.call(f.out.querySelectorAll('.cvt-tile.on'), function (n) { n.classList.remove('on'); });
              t.classList.add('on');
              pick = x;
              bar.classList.add('ready');
              bar.classList.remove('cvt-g-cert', 'cvt-g-ca', 'cvt-g-box', 'cvt-g-key', 'cvt-g-csr');
              bar.classList.add('cvt-g-' + x.group);
              var locks = x.password || x.password_optional;
              pwWrap.hidden = !locks;
              pwF.querySelector('.cg-l').textContent = tr(x.password ? 'A password for it' : 'A password for it (optional)');
              pwS.textContent = tr(x.password ? (x.format === 'jks' ? 'JKS: 6 characters at least.' : '4 characters at least.')
                : 'Empty: the file is not locked. Given: 4 characters at least.');
              pw.placeholder = tr(x.password ? 'a password for the new file' : 'none - not locked');
              clear(chosen);
              var badge = data('span', 'cvt-pick-b', wd[1] || '?');
              chosen.appendChild(badge);
              var cw = el('div', 'cvt-pick-w');
              cw.appendChild(el('small', '', 'You get'));
              var nm = el('div', 'cvt-pick-n');
              nm.appendChild(el('b', '', wd[0]));
              if (x.ext) nm.appendChild(data('span', 'cvt-ext', x.ext));
              cw.appendChild(nm);
              cw.appendChild(el('span', 'cvt-pick-s', wd[2]));
              chosen.appendChild(cw);
              matchSay();
              try { bar.scrollIntoView({block: 'nearest', behavior: 'smooth'}); } catch (e) { }
              if (x.password) setTimeout(function () { try { pw.focus({preventScroll: true}); } catch (e) { } }, 350);
            };
            tiles.appendChild(t);
          });
          sec.appendChild(tiles);
          f.out.appendChild(sec);
        });
        /* 1.0.179: the file made - its own card under the tiles (not a bar over them): what
           comes out, its password twice, the button */
        var bar = el('div', 'cvt-done');
        bar.appendChild(stepHead(3, 'Your file', 'download'));
        var row = el('div', 'cvt-done-row');
        var chosen = el('div', 'cvt-pick');
        chosen.appendChild(el('span', 'cvt-pick-none', 'Pick what to make above.'));
        row.appendChild(chosen);
        var pwWrap = el('div', 'cvt-pws');
        var pwF = labelled('A password for it', pwBox(pw), '4 characters at least.', pw);
        var pwS = pwF.querySelector('.cg-s');
        var pw2F = labelled('Once more', pwBox(pw2), '', pw2);
        var match = el('span', 'cvt-match');
        pw2F.appendChild(match);
        pwWrap.appendChild(pwF);
        pwWrap.appendChild(pw2F);
        pwWrap.hidden = true;
        row.appendChild(pwWrap);
        var go = cmdButton('Convert and download', 'download', 'primary');
        go.classList.add('cvt-go');
        go.disabled = true;
        row.appendChild(go);
        bar.appendChild(row);
        f.out.appendChild(bar);
        function matchSay() {
          var need = pick && (pick.password || (pick.password_optional && (pw.value || pw2.value)));
          clear(match);
          match.className = 'cvt-match';
          var ok = true;
          if (need && (pw.value || pw2.value)) {
            ok = pw.value === pw2.value;
            match.classList.add(ok ? 'ok' : 'bad');
            match.appendChild(icon(ok ? 'check' : 'close', 13));
            match.appendChild(el('span', '', ok ? 'the same' : 'not the same'));
          }
          if (need && !pw.value) ok = !pick.password;
          go.disabled = !pick || !ok;
        }
        pw.addEventListener('input', matchSay);
        pw2.addEventListener('input', matchSay);
        go.onclick = function () {
          if (!pick) return;
          var b = source();
          b.to = pick.format;
          if (pick.password || (pick.password_optional && (pw.value || pw2.value))) {
            if (pw.value.length < (pick.format === 'jks' ? 6 : 4)) { toast('the password is too short', 'bad'); pw.focus(); return; }
            if (pw.value !== pw2.value) { toast('the two passwords are not the same', 'bad'); pw2.focus(); return; }
            b.out_password = pw.value;
          }
          busy(go, true);
          o.call(b).then(function (r) {
            saveB64(r);
            toast(tr('downloaded') + ': ' + r.filename, 'good');
          }).catch(function (e) { toast(String(e.message || e), 'bad'); }).then(function () { busy(go, false); });
        };
        try { f.found.scrollIntoView({block: 'start', behavior: 'smooth'}); } catch (e) { }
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
