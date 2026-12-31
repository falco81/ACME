// Switched off for a while, on the page (1.0.308) - driven by test/test_cert_pause_page.py.
// node test/cert_pause_page.js BASE PASSWORD LANG off|on
const {chromium} = require('playwright');
const fs = require('fs');
const [base, pass, lang, step] = process.argv.slice(2);
const SHOTS = process.env.PAUSE_SHOTS || '';
const ENGLISH = ['Switch on / off', 'Renewal by itself', 'This certificate only', 'The whole target',
  'Everything off', 'Everything on', 'runs after deploying here', 'Switch on again', 'switched off'];
(async () => {
  const out = {errors: []};
  const browser = await chromium.launch();
  try {
    const ctx = await browser.newContext({viewport: {width: 1400, height: 900}, deviceScaleFactor: 1});
    await ctx.addCookies([{name: 'acme_lang', value: lang, url: base}]);
    const page = await ctx.newPage();
    page.on('pageerror', e => out.errors.push(String(e.message || e)));
    await page.goto(base + '/admin/index.php');
    await page.fill('#in-name', 'tester');
    await page.type('#in-pass', pass);
    await Promise.all([page.waitForNavigation(), page.click('#in-go')]);
    await page.waitForTimeout(1200);
    await page.evaluate(() => showTab('certs'));
    await page.waitForSelector('#ct-table tbody tr');
    await page.waitForTimeout(600);
    const row = page.locator('#ct-table tbody tr', {hasText: 'wild'}).first();
    const shot = async (name, el) => { if (SHOTS) { fs.mkdirSync(SHOTS, {recursive: true}); await (el || page).screenshot({path: `${SHOTS}/${name}-${lang}.png`}); } };
    const menu = async (english) => {
      const bx = await row.locator('td').nth(1).boundingBox();
      await page.mouse.click(bx.x + 20, bx.y + bx.height / 2, {button: 'right'});
      await page.waitForTimeout(400);
      if (english === null) return;
      const okd = await page.evaluate((en) => {
        const want = (window.I18N && I18N.on && typeof i18nText === 'function' ? (i18nText(en) || en) : en).trim();
        const n = [...document.querySelectorAll('.cxm:not(.cxm-sub) .cxm-i')].find(x => { const l = x.querySelector('.cxm-l'); return l && l.textContent.trim().startsWith(want); });
        if (!n) return false;
        n.click();
        return true;
      }, english);
      if (!okd) throw new Error('no menu item ' + english);
    };
    if (step === 'off') {
      await menu(null);
      await shot('pause-menu');
      await page.keyboard.press('Escape');
      await menu('Switch on / off…');
      await page.waitForSelector('.ps-chain');
      await page.waitForTimeout(300);
      out.chains = await page.locator('.ps-chain').count();
      await shot('pause-window', page.locator('#modal .modal, #modal').first());
      // the chain of edge1 off: the deployment and its test, nothing else
      const ch = page.locator('.ps-chain', {hasText: 'edge1'}).first();
      await ch.locator('.ps-head .sw').first().click();
      await page.waitForTimeout(300);
      await shot('pause-window-one-off', page.locator('#modal .modal, #modal').first());
      const txt = await page.locator('#modal').innerText();
      out.english = lang === 'cs' ? ENGLISH.filter(w => txt.indexOf(w) >= 0) : [];
      out.hscroll = await page.evaluate(() => { const m = document.querySelector('#modal .modal') || document.querySelector('#modal'); return m ? Math.max(0, m.scrollWidth - m.clientWidth) : 0; });
      const save = await page.evaluate(() => { const w = (window.I18N && I18N.on ? (i18nText('Save') || 'Save') : 'Save'); const b = [...document.querySelectorAll('#modal button')].find(x => x.textContent.trim() === w); if (b) b.click(); return !!b; });
      if (!save) throw new Error('no Save');
      await page.waitForTimeout(1500);
      await page.waitForSelector('#ct-table tbody tr .ct-paused', {timeout: 8000}).catch(() => null);
      out.tagged = await row.locator('.ct-paused').count() > 0;
      if (lang === 'cs') {
        const rt = await row.innerText();
        ENGLISH.forEach(w => { if (rt.indexOf(w) >= 0) out.english.push('row: ' + w); });
      }
      await shot('pause-row', row);
      // the detail: one tag a row, the power buttons amber while off
      await row.locator('td').nth(1).click();
      await page.waitForSelector('#modal .ct-depoff, #modal tr', {timeout: 8000});
      await page.waitForTimeout(800);
      out.powerOff = await page.locator('#modal .iconbtn.pw-off').count();
      out.oldButton = await page.evaluate(() => { const w = (window.I18N && I18N.on ? (i18nText('Switch on / off…') || '') : 'Switch on / off…'); return [...document.querySelectorAll('#modal .btnrow button')].some(b => b.textContent.trim() === w); });
      const dep = page.locator('#modal .ct-depoff').first();
      if (await dep.count()) { await dep.evaluate(e => e.scrollIntoView({block: 'center'})); await page.waitForTimeout(300); }
      await shot('pause-detail', page.locator('#modal .modal, #modal').first());
      await page.keyboard.press('Escape');
    } else {
      await menu('Switch on again');
      await page.waitForTimeout(1500);
      await page.waitForFunction(() => !document.querySelector('#ct-table tbody tr .ct-paused'), null, {timeout: 8000}).catch(() => null);
      out.untagged = await row.locator('.ct-paused').count() === 0;
    }
  } catch (e) {
    out.error = String(e && e.stack || e);
  } finally {
    await browser.close();
  }
  console.log(JSON.stringify(out));
})();
