// Settings → Agent fleet (1.0.138, fleet.js) in Chromium against a real daemon (test/test_f138_fleet.py
// Pages: daemon + php -S, agents' state, groups, a template and a discovery seeded).
//
//   node test/f138_fleet_page.js BASE_URL PASSWORD
//
// For English and Czech at 1400 and 390 px: the hero (health ring, versions), Groups (cards),
// Agents (rows, choose two: the bulk bar; Compare: the drift popup), Templates, Updates (the rings'
// form and its plan), Not managed (by risk) and its Take over (the preview: what happens, the
// policy lines). Nothing wider than the page; no error on the page. At 1400 in English the policy
// builder opened from a template: its fleet templates. Screenshots into $ACME_TEST_SHOTS.
// Prints one line of JSON: {checks: {name: value}, errors: [...], error?}.
const { chromium } = require('playwright');

(async () => {
  const [base, pass] = process.argv.slice(2);
  const shots = process.env.ACME_TEST_SHOTS || '';
  const browser = await chromium.launch();
  const out = {checks: {}, errors: []};
  const shot = async (page, name, sel) => {
    if (!shots) return;
    await page.waitForTimeout(250);
    if (sel) { const e = await page.$(sel); if (e) { await e.screenshot({path: shots + '/' + name + '.png'}); return; } }
    await page.screenshot({path: shots + '/' + name + '.png', fullPage: false});
  };
  const fits = (page) => page.evaluate(() => {
    if (document.documentElement.scrollWidth > window.innerWidth + 1) return 'page ' + document.documentElement.scrollWidth;
    const bad = [];
    document.querySelectorAll('#fl-root *').forEach((x) => {
      const r = x.getBoundingClientRect();
      if (!r.width || !x.offsetParent) return;
      if (x.closest('.fl-tabs, .fl-diff, .fl-cmd')) return;       /* they scroll by themselves */
      if (r.right > window.innerWidth + 1 || r.left < -1) bad.push((x.className || x.tagName) + ' ' + Math.round(r.left) + '-' + Math.round(r.right));
    });
    const mb = document.getElementById('modal-body');
    if (mb && mb.offsetParent && mb.scrollWidth > mb.clientWidth + 1) bad.push('modal ' + mb.scrollWidth + '>' + mb.clientWidth);
    return bad.length ? bad.slice(0, 4).join('; ') : true;
  });
  const tab = async (page, i) => {
    await page.evaluate((n) => document.querySelectorAll('.fl-tab')[n].click(), i);
    await page.waitForTimeout(500);
    /* the view under the tabs in sight (a phone: the hero is a screen of its own) */
    await page.evaluate(() => { const t = document.querySelector('.fl-tabs'); if (t && window.innerWidth < 700) t.scrollIntoView(); });
  };
  const close = async (page) => {
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
    await page.evaluate(() => { const m = document.getElementById('modal'); if (m && !m.hidden && typeof closeModal === 'function') closeModal(true); });
    await page.waitForTimeout(200);
  };
  try {
    for (const [lang, w] of [['en', 1400], ['en', 390], ['cs', 1400], ['cs', 390]]) {
      const tag = lang + w + '_';
      const ctx = await browser.newContext({viewport: {width: w, height: w > 500 ? 940 : 844}, deviceScaleFactor: 1});
      await ctx.addCookies([{name: 'acme_lang', value: lang, url: base}]);
      const page = await ctx.newPage();
      page.on('pageerror', e => out.errors.push(tag + String(e.message || e)));
      page.on('console', m => { if (m.type() === 'error' && !/favicon|Failed to load resource/.test(m.text())) out.errors.push(tag + 'console: ' + m.text()); });
      await page.goto(base + '/admin/index.php');
      await page.fill('#in-name', 'tester');
      await page.type('#in-pass', pass);
      await Promise.all([page.waitForNavigation(), page.click('#in-go')]);
      await page.waitForTimeout(900);
      await page.evaluate(() => { try { localStorage.removeItem('acme.fleet.tab'); } catch (e) { } });
      await page.evaluate(() => document.querySelector('.tabs button[data-tab="settings"]').click());
      await page.waitForTimeout(300);
      await page.evaluate(() => document.querySelector('#ctl-nav button[data-pane="fleet"]').click());
      await page.waitForFunction(() => document.querySelector('#fl-root .fl-hero'), null, {timeout: 30000});
      await page.waitForTimeout(900);
      out.checks[tag + 'tab'] = await page.evaluate(() => document.querySelector('.fl-tab.on span:not(.fl-ic):not(.fl-tab-n)').textContent);
      out.checks[tag + 'groups'] = await page.evaluate(() => document.querySelectorAll('.fl-group').length);
      out.checks[tag + 'words'] = await page.evaluate(() => document.querySelector('#fl-root').innerText.slice(0, 4000));
      out.checks[tag + 'fits'] = await page.evaluate(() => true);
      let f = await fits(page);
      if (f !== true) out.checks[tag + 'fits'] = 'groups: ' + f;
      await page.evaluate(() => document.querySelector('#pane-fleet').scrollIntoView());
      await shot(page, tag + 'groups');
      await shot(page, tag + 'hero', '.fl-hero');
      // 1.0.208: a group made here is shown at once - the dialog's focus back on "New group" kept the
      // old cards until F5
      if (!('made_shown' in out.checks)) {
        const before = await page.evaluate(() => document.querySelectorAll('.fl-group').length);
        await page.evaluate(() => Array.from(document.querySelectorAll('#fl-root .btn')).filter(b => /New group|Nová skupina/.test(b.textContent))[0].click());
        await page.waitForTimeout(400);
        await page.evaluate(() => { const i = document.querySelector('#modal-body input'); i.value = 'Made here ' + Date.now(); i.dispatchEvent(new Event('input')); });
        await page.evaluate(() => Array.from(document.querySelectorAll('#modal .btn.primary')).slice(-1)[0].click());
        await page.waitForTimeout(2500);
        out.checks.made_shown = (await page.evaluate(() => document.querySelectorAll('.fl-group').length)) === before + 1;
        // ...and a member added to it through its pencil: its card says so at once
        const card = await page.evaluate(() => { const g = Array.from(document.querySelectorAll('.fl-group')).filter(g => /Made here/.test(g.textContent))[0];
          const b = g.querySelector('button'); b.focus(); b.click(); return g.innerText; });
        await page.waitForTimeout(500);
        await page.evaluate(() => { const c = document.querySelector('#modal-body .fl-mem-r input[type=checkbox]'); c.click(); });
        await page.evaluate(() => Array.from(document.querySelectorAll('#modal .btn.primary')).slice(-1)[0].click());
        await page.waitForTimeout(2500);
        out.checks.member_shown = await page.evaluate((was) => { const g = Array.from(document.querySelectorAll('.fl-group')).filter(g => /Made here/.test(g.textContent))[0];
          return !!g && g.innerText !== was; }, card);
      }
      // ---- 1.0.210: the group's template made from its members, its Check; an agent's add-on ----
      {
        const first = !('gt_saved' in out.checks);
        const opened = await page.evaluate(() => { const g = Array.from(document.querySelectorAll('.fl-group')).filter(g => /Web servers/.test(g.textContent))[0];
          const b = g && Array.from(g.querySelectorAll('.fl-group-a .btn')).filter(b => /group template|šablon/i.test(b.textContent))[0]; if (b) b.click(); return !!b; });
        out.checks[tag + 'gt_button'] = opened;
        if (opened) {
          await page.waitForFunction(() => document.querySelector('#modal-body .fl-gt-hero') || document.querySelector('#modal-body .ct-bad'), null, {timeout: 20000});
          await page.waitForTimeout(400);
          out.checks[tag + 'gt_lines'] = await page.evaluate(() => document.querySelectorAll('#modal-body .fl-ll-r').length);
          out.checks[tag + 'gt_members'] = await page.evaluate(() => document.querySelectorAll('#modal-body .fl-gt-m').length);
          f = await fits(page);
          if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'group template: ' + f;
          await shot(page, tag + 'group_template', '#modal-box');
          if (first) {
            await page.evaluate(() => Array.from(document.querySelectorAll('#modal .btn.primary')).slice(-1)[0].click());
            await page.waitForTimeout(2500);
            out.checks.gt_saved = await page.evaluate(() => { const g = Array.from(document.querySelectorAll('.fl-group')).filter(g => /Web servers/.test(g.textContent))[0];
              return !!g && /Group Web servers/.test(g.innerText) && Array.from(g.querySelectorAll('.btn')).some(b => /^\s*Check\s*$/.test(b.textContent)); });
          } else await close(page);
          // Check: stays open, says what it found
          await page.evaluate(() => { const g = Array.from(document.querySelectorAll('.fl-group')).filter(g => /Web servers/.test(g.textContent))[0];
            const b = Array.from(g.querySelectorAll('.fl-group-a .btn')).filter(b => /^\s*(Check|Zkontrolovat)\s*$/.test(b.textContent))[0]; if (b) b.click(); });
          await page.waitForFunction(() => document.querySelector('#modal-body .fl-gt-ban') || document.querySelector('#modal-body .ct-bad'), null, {timeout: 20000}).catch(() => {});
          await page.waitForTimeout(300);
          out.checks[tag + 'gt_check'] = await page.evaluate(() => { const b = document.querySelector('#modal-body .fl-gt-ban'); return b ? b.className.split(' ').pop() : 'none'; });
          await page.evaluate(() => Array.from(document.querySelectorAll('#modal-foot .btn')).filter(b => /Check again|Zkontrolovat znovu/.test(b.textContent))[0].click());
          await page.waitForTimeout(1200);
          out.checks[tag + 'gt_check_open'] = await page.evaluate(() => !document.getElementById('modal').hidden && !!document.querySelector('#modal-body .fl-gt-ban'));
          f = await fits(page);
          if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'check: ' + f;
          await shot(page, tag + 'group_check', '#modal-box');
          await close(page);
        }
        // the add-on of web-brno-01: what only it allows
        await tab(page, 1);
        await page.evaluate(() => { const r = Array.from(document.querySelectorAll('.fl-arow')).filter(r => /web-brno-01/.test(r.textContent))[0];
          r.querySelector('.fl-addon-b').click(); });
        await page.waitForFunction(() => document.querySelector('#modal-body .fl-ao-stack') || document.querySelector('#modal-body .ct-bad'), null, {timeout: 20000});
        await page.waitForTimeout(400);
        out.checks[tag + 'ao_added'] = await page.evaluate(() => document.querySelectorAll('#modal-body .fl-gt-sec.add .fl-ll-r').length);
        f = await fits(page);
        if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'add-on: ' + f;
        await shot(page, tag + 'addon', '#modal-box');
        if (first) {
          await page.evaluate(() => Array.from(document.querySelectorAll('#modal .btn.primary')).slice(-1)[0].click());
          await page.waitForFunction(() => /up to date|aktualiz/i.test((document.querySelector('#modal-body .fl-gt-ban') || {}).textContent || ''), null, {timeout: 20000}).catch(() => {});
          await page.waitForTimeout(500);
          out.checks.ao_updated = await page.evaluate(() => !document.getElementById('modal').hidden && document.querySelectorAll('#modal-body .fl-gt-sec.keep .fl-ll-r').length);
          await shot(page, tag + 'addon_updated', '#modal-box');
          // written by hand: the editor, the save button shown with it
          await page.evaluate(() => Array.from(document.querySelectorAll('#modal-foot .btn')).filter(b => /Write it by hand/.test(b.textContent))[0].click());
          await page.waitForTimeout(400);
          out.checks.ao_editor = await page.evaluate(() => { const t = document.querySelector('#modal-body .fl-ao-edit textarea'); const s = document.querySelector('#modal-foot .fl-ao-save');
            return !!t && /allow/.test(t.value) && !!s && !s.hidden; });
          await shot(page, tag + 'addon_edit', '#modal-box');
        }
        await close(page);
        await page.waitForTimeout(1500);
        out.checks[tag + 'ao_chip'] = await page.evaluate(() => { const r = Array.from(document.querySelectorAll('.fl-arow')).filter(r => /web-brno-01/.test(r.textContent))[0];
          const b = r && r.querySelector('.fl-addon-b'); return b ? b.textContent.trim() : ''; });
        // ---- 1.0.213: the anomalies of a group: the bell chips on the agents, the dialog ----
        out.checks[tag + 'w_chips'] = await page.evaluate(() => document.querySelectorAll('.fl-arow .fl-wchip').length);
        await tab(page, 0);
        const wOpen = await page.evaluate(() => { const g = Array.from(document.querySelectorAll('.fl-group')).filter(g => /Web servers/.test(g.textContent))[0];
          const b = g && Array.from(g.querySelectorAll('.fl-group-a .btn')).filter(b => /Anomalies|Anomálie/.test(b.textContent))[0]; if (b) b.click(); return !!b; });
        out.checks[tag + 'w_button'] = wOpen;
        if (wOpen) {
          await page.waitForFunction(() => document.querySelector('#modal-body .fl-whero') || document.querySelector('#modal-body .ct-bad'), null, {timeout: 20000});
          await page.waitForTimeout(400);
          if (first) {
            out.checks.w_cards = await page.evaluate(() => document.querySelectorAll('#modal-body .fl-wcard').length);
            out.checks.w_calm = await page.evaluate(() => document.querySelectorAll('#modal-body .fl-wcalm:not(.off) .fl-gt-m').length);
            out.checks.w_items = await page.evaluate(() => document.querySelectorAll('#modal-body .fl-gt-sec.del .fl-wi, #modal-body .fl-gt-sec.bad .fl-wi').length);
          }
          f = await fits(page);
          if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'anomalies: ' + f;
          await shot(page, tag + 'anomalies', '#modal-box');
          if (first) {
            await page.evaluate(() => Array.from(document.querySelectorAll('#modal-foot .btn.primary')).slice(-1)[0].click());
            // 1.0.219: Approve all asks the agents first
            await page.waitForFunction(() => document.querySelector('#modal-body .fl-gt-ban'), null, {timeout: 150000}).catch(() => {});
            await page.waitForTimeout(500);
            out.checks.w_approved = await page.evaluate(() => { const b = document.querySelector('#modal-body .fl-gt-ban');
              return b && !document.querySelector('#modal-body .fl-wcard .fl-gt-sec.del') ? b.className.split(' ').pop() : 'none'; });
            await shot(page, tag + 'anomalies_approved', '#modal-box');
          }
          await close(page);
        }
      }
      // ---- agents: two chosen, the bulk bar, Compare ----
      await tab(page, 1);
      out.checks[tag + 'agents'] = await page.evaluate(() => document.querySelectorAll('.fl-arow:not(.fl-ahead)').length);
      await page.evaluate(() => { const c = document.querySelectorAll('.fl-arow:not(.fl-ahead) input[type=checkbox]'); c[0].click(); c[1].click(); });
      await page.waitForTimeout(300);
      out.checks[tag + 'bulk'] = await page.evaluate(() => document.querySelector('.fl-bulk.on') ? document.querySelectorAll('.fl-bulk .btn').length : 0);
      f = await fits(page);
      if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'agents: ' + f;
      await shot(page, tag + 'agents');
      await page.evaluate(() => document.querySelector('.fl-bulk .fl-cmp').click());
      await page.waitForFunction(() => document.querySelector('.fl-dcard') || document.querySelector('.fl-drift-none'), null, {timeout: 20000});
      await page.waitForTimeout(400);
      out.checks[tag + 'drift'] = await page.evaluate(() => !!document.querySelector('.fl-dcard'));
      // 1.0.213: what is missing as commands for the server, copied all at once
      out.checks[tag + 'drift_cmds'] = await page.evaluate(() => { const c = document.querySelector('.fl-dcard.differs .fl-cmds');
        if (!c) return 'none'; const l = Array.from(c.querySelectorAll('.fl-cmds-r code')).map(x => x.textContent);
        window.copyText = function (t) { window.COPIED = t; }; c.querySelector('.fl-cmds-h .btn').click(); return l.length > 0 && l.every(x => /^(sudo )?acme-agent allow \S/.test(x)) ? l.length : l.join(' | '); });
      await page.waitForTimeout(300);
      out.checks[tag + 'drift_copied'] = await page.evaluate(() => /^(sudo )?acme-agent allow \S/.test(window.COPIED || '') && !/owner=/.test(window.COPIED || ''));
      f = await fits(page);
      if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'drift: ' + f;
      out.checks[tag + 'drift_re'] = await page.evaluate(() => document.querySelectorAll('.fl-dcard .fl-dcard-re').length);
      await shot(page, tag + 'drift', '#modal-box');
      await close(page);
      // 1.0.214: each row asked again on its own; all of an agent's policy as commands
      out.checks[tag + 'row_re'] = await page.evaluate(() => document.querySelectorAll('.fl-arow:not(.fl-ahead) .fl-a-re').length);
      const pcb = await page.evaluate(() => { const b = document.querySelector('.fl-arow .fl-pcmd-b'); if (!b) return false;
        window.COPIED = ''; window.copyText = function (t) { window.COPIED = t; }; b.click(); return true; });
      if (pcb) {
        await page.waitForSelector('.fl-pc', {timeout: 20000});
        await page.waitForTimeout(300);
        out.checks[tag + 'pc_lines'] = await page.evaluate(() => document.querySelectorAll('.fl-pc .fl-cmds-r').length);
        out.checks[tag + 'pc_tiles'] = await page.evaluate(() => document.querySelectorAll('.fl-pc .fl-pc-tile').length);
        out.checks[tag + 'pc_copied'] = await page.evaluate(() => (window.COPIED || '').split('\n').filter(x => x).every(x => /^(sudo )?acme-agent \S/.test(x)) && !!window.COPIED);
        f = await fits(page);
        if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'policy: ' + f;
        await shot(page, tag + 'policy', '#modal-box');
        await close(page);
      } else out.checks[tag + 'pc_lines'] = 'no button';
      // ---- templates ----
      await tab(page, 2);
      out.checks[tag + 'templates'] = await page.evaluate(() => document.querySelectorAll('.fl-tpl').length);
      f = await fits(page);
      if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'templates: ' + f;
      await shot(page, tag + 'templates');
      // ---- updates ----
      await tab(page, 3);
      // 1.0.217: the versions said at once, each version with its agents by name
      out.checks[tag + 'v_sum'] = await page.evaluate(() => document.querySelectorAll('.fl-vsum').length);
      out.checks[tag + 'v_names'] = await page.evaluate(() => document.querySelectorAll('.fl-upd .fl-vnames .fl-chip').length);
      await page.waitForFunction(() => document.querySelector('.fl-plan .fl-plan-r'), null, {timeout: 20000}).catch(() => {});
      out.checks[tag + 'plan'] = await page.evaluate(() => document.querySelectorAll('.fl-plan .fl-plan-r').length);
      f = await fits(page);
      if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'updates: ' + f;
      await shot(page, tag + 'updates');
      // ---- not managed, and the take-over ----
      await tab(page, 4);
      await page.waitForFunction(() => document.querySelector('.fl-um-r'), null, {timeout: 20000});
      out.checks[tag + 'unmanaged'] = await page.evaluate(() => document.querySelectorAll('.fl-um-r').length);
      f = await fits(page);
      if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'unmanaged: ' + f;
      await shot(page, tag + 'unmanaged');
      await page.evaluate(() => document.querySelector('.fl-um-a .btn.primary').click());
      await page.waitForFunction(() => document.querySelector('.fl-to-g'), null, {timeout: 20000});
      await page.waitForTimeout(400);
      out.checks[tag + 'takeover'] = await page.evaluate(() => document.querySelectorAll('.fl-to-s').length >= 4 && document.querySelectorAll('.fl-to-it').length >= 3);
      f = await fits(page);
      if (f !== true && out.checks[tag + 'fits'] === true) out.checks[tag + 'fits'] = 'takeover: ' + f;
      await shot(page, tag + 'takeover', '#modal-box');
      await close(page);
      // ---- the group's editor (wide only) ----
      if (w === 1400) {
        await tab(page, 0);
        await page.evaluate(() => document.querySelector('.fl-group .fl-edit').click());
        await page.waitForFunction(() => document.querySelector('.fl-mem-r'), null, {timeout: 10000});
        await shot(page, tag + 'group_edit', '#modal-box');
        await close(page);
      }
      // ---- 1.0.147: the lines as acme-agent commands; a template written and edited by hand ----
      if (w === 1400) {
        await tab(page, 2);
        await page.evaluate(() => document.querySelectorAll('.fl-tpl-as button')[1].click());
        await page.waitForFunction(() => document.querySelector('.fl-tpl-lines.cmds'), null, {timeout: 10000});
        out.checks[tag + 'as_cmds'] = await page.evaluate(() => Array.from(document.querySelectorAll('.fl-tpl-lines.cmds code')).every(c => /^acme-agent (allow|limit|require|audit) /.test(c.textContent)) &&
          !Array.from(document.querySelectorAll('.fl-tpl-lines code')).some(c => /sudo/.test(c.textContent)));
        out.checks[tag + 'as_words'] = await page.evaluate(() => document.querySelector('.fl-tpl-as').innerText + ' | ' + document.querySelector('.fl-tpl-top .btn.primary').innerText);
        await shot(page, tag + 'templates_cmds');
        await page.evaluate(() => document.querySelectorAll('.fl-tpl-as button')[0].click());
        await page.waitForTimeout(200);
        out.checks[tag + 'as_back'] = await page.evaluate(() => !document.querySelector('.fl-tpl-lines.cmds') && /^allow /.test(document.querySelector('.fl-tpl-lines code').textContent));
      }
      // ---- 1.0.148: New template… is the policy builder with no agent, saved as a template ----
      if (lang === 'en' && w === 1400) {
        const appTile = (n) => page.evaluate((k) => document.querySelectorAll('#pb-s-tpl .pb-tpl:not(.pb-ftpl)')[k].click(), n);
        await page.evaluate(() => document.querySelector('.fl-tpl-top .btn.primary').click());
        await page.waitForFunction(() => document.querySelector('.pb-save-tpl') && document.querySelector('#pb-s-tpl .pb-tpl'), null, {timeout: 20000});
        out.checks.tpl_builder = await page.evaluate(() => document.getElementById('modal-title').textContent + ' | ' + !!document.querySelector('.pb-plat') + ' ' +
          !document.getElementById('pb-s-needs') + ' ' + document.querySelectorAll('.pb-tab').length + ' ' + document.querySelector('.pb-seg-b.on').textContent);
        await page.fill('.pb-save-tpl .pb-title', 'Hand made');
        await page.evaluate(() => document.querySelector('.pb-save-tpl .btn.primary').click());
        await page.waitForTimeout(700);
        out.checks.tpl_bad_kept = await page.evaluate(() => !!document.querySelector('.pb-save-tpl'));
        await appTile(0);
        await page.waitForTimeout(300);
        /* the output: numbered lines wrapped under themselves - nothing across, one copy each */
        await page.evaluate(() => document.querySelectorAll('.pb-tab')[1].click());
        await page.waitForTimeout(200);
        out.checks.tpl_out = await page.evaluate(() => { const p = document.querySelector('.pb-pre');
          return p.querySelectorAll('.pb-ln').length > 0 && p.querySelectorAll('.pb-ln-cp').length === p.querySelectorAll('.pb-ln').length &&
            p.scrollWidth <= p.clientWidth + 1 && !!p.querySelector('.k-bin') && /acme-agent allow/.test(p.textContent) && !!document.querySelector('.pb-term-bar .pb-term-n'); });
        await page.evaluate(() => { window.copyText = function (t) { window.COPIED = t; }; document.querySelector('.pb-pre .pb-ln-cp').click(); });
        out.checks.tpl_line_copy = await page.evaluate(() => /^(sudo )?acme-agent allow \S/.test(window.COPIED || '') && !/\n./.test(window.COPIED || ''));
        await page.evaluate(() => document.querySelectorAll('.pb-tab')[0].click());
        await shot(page, 'tpl_new', '#modal-box');
        const n1 = await page.evaluate(() => document.querySelectorAll('.pb-pre .pb-ln').length);
        await page.evaluate(() => document.querySelector('.pb-save-tpl .btn.primary').click());
        await page.waitForFunction(() => Array.from(document.querySelectorAll('.fl-tpl.own b')).some(b => b.textContent === 'Hand made'), null, {timeout: 15000});
        await page.waitForTimeout(300);
        out.checks.tpl_new = await page.evaluate((n) => { const c = Array.from(document.querySelectorAll('.fl-tpl.own')).filter(c => /Hand made/.test(c.textContent))[0];
          return (c.querySelectorAll('.fl-tpl-lines code').length === n) + ' ' + c.innerText.includes('v1') + ' ' + !document.querySelector('.pb-save-tpl'); }, n1);
        await page.evaluate(() => { const c = Array.from(document.querySelectorAll('.fl-tpl.own')).filter(c => /Hand made/.test(c.textContent))[0]; Array.from(c.querySelectorAll('.btn')).filter(b => /Edit/.test(b.textContent))[0].click(); });
        await page.waitForFunction(() => document.querySelector('.pb-save-tpl') && document.querySelectorAll('.pb-pre .pb-ln').length > 0, null, {timeout: 20000});
        out.checks.tpl_edit_pl_locked = await page.evaluate((n) => !document.querySelector('.pb-plat') && document.querySelectorAll('.pb-pre .pb-ln').length === n &&
          document.querySelector('.pb-save-tpl .pb-title').value === 'Hand made' && /Edit the fleet template/.test(document.getElementById('modal-title').textContent), n1);
        await appTile(1);
        await page.waitForTimeout(300);
        const n2 = await page.evaluate(() => document.querySelectorAll('.pb-pre .pb-ln').length);
        await page.fill('.pb-save-tpl .pb-title', 'Hand made 2');
        await page.evaluate(() => document.querySelector('.pb-save-tpl .btn.primary').click());
        await page.waitForFunction(() => Array.from(document.querySelectorAll('.fl-tpl.own b')).some(b => b.textContent === 'Hand made 2'), null, {timeout: 15000});
        await page.waitForTimeout(300);
        out.checks.tpl_edit = await page.evaluate((n) => { const c = Array.from(document.querySelectorAll('.fl-tpl.own')).filter(c => /Hand made 2/.test(c.textContent))[0];
          return (c.querySelectorAll('.fl-tpl-lines code').length === n && n > 0) + ' ' + c.innerText.includes('v2') + ' ' + Array.from(document.querySelectorAll('.fl-tpl.own b')).filter(b => /^Hand made/.test(b.textContent)).length; }, n2);
        await shot(page, 'tpl_after_edit');
      }
      // ---- the builder from a template: its fleet templates ----
      if (lang === 'en' && w === 1400) {
        await tab(page, 2);
        await page.evaluate(() => Array.from(document.querySelectorAll('.fl-tpl')).filter(c => /nginx web/.test(c.textContent))[0].querySelectorAll('.btn')[1].click());
        await page.waitForTimeout(600);
        const pick = await page.$('#modal-foot .btn.primary');
        if (pick && await page.evaluate(() => /Open/.test(document.querySelector('#modal-foot .btn.primary').textContent))) { await pick.click(); }
        await page.waitForFunction(() => document.querySelector('.pb-fleet .pb-ftpl'), null, {timeout: 30000});
        await page.waitForTimeout(500);
        out.checks.builder_fleet = await page.evaluate(() => document.querySelectorAll('.pb-fleet .pb-ftpl').length);
        out.checks.builder_from = await page.evaluate(() => document.querySelector('.pb-seg-b.on').textContent);
        await page.evaluate(() => document.querySelector('.pb-fleet').scrollIntoView());
        await shot(page, 'builder_fleet', '#modal-box');
        /* 1.0.147: the allow lines with sudo or without */
        await page.evaluate(() => document.querySelectorAll('.pb-tab')[1].click());
        await page.waitForTimeout(200);
        out.checks.builder_sudo_on = await page.evaluate(() => /^sudo acme-agent /m.test(document.querySelector('.pb-pre').textContent));
        await page.evaluate(() => document.querySelector('.pb-sudo').click());
        await page.waitForTimeout(200);
        out.checks.builder_sudo_off = await page.evaluate(() => !/sudo/.test(document.querySelector('.pb-pre').textContent) && /^acme-agent allow /m.test(document.querySelector('.pb-pre').textContent));
        await page.evaluate(() => document.querySelector('.pb-sudo').scrollIntoView({block: 'center'}));
        await shot(page, 'builder_sudo', '#modal-box');
        await page.evaluate(() => document.querySelector('.pb-sudo').click());
        await close(page);
      }
      await ctx.close();
    }
  } catch (e) {
    out.error = String(e && e.stack || e);
  }
  await browser.close();
  console.log(JSON.stringify(out));
})();
