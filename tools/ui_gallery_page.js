// The pages' half of tools/ui_gallery.py: every tab and every pane of Settings, photographed.
//
//   node tools/ui_gallery_page.js BASE_URL PASSWORD OUTDIR WIDTHS THEMES [ONLY]
//
// WIDTHS "1400,390", THEMES "dark,light", ONLY "certs,reqprofiles" (empty: all). One PNG a page:
// OUTDIR/<theme>-<width>/<tab>[-<pane>].png, the whole page (the frame let go, so what scrolls
// inside a card is in the picture too). Prints one line of JSON: what was taken, the errors.
// ACME_CHROME: a Chromium of its own for Playwright, when its own is not installed.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const [base, pass, outdir, widthsArg, themesArg, onlyArg] = process.argv.slice(2);
const widths = (widthsArg || '1400').split(',').map(Number);
const themes = (themesArg || 'dark').split(',');
const only = (onlyArg || '').split(',').filter(Boolean);
const wanted = name => !only.length || only.includes(name);

async function settle(page) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(900);
}

async function shoot(page, file) {
  // the frame let go: the page scrolls as one, so the whole of it is in the picture
  const tag = await page.addStyleTag({content: 'html,body.framed{height:auto!important;overflow:visible!important}' +
    'body.framed>.wrap{height:auto!important;display:block!important}' +
    'body.framed>.wrap>.panel{overflow:visible!important}' +
    '.card.held{max-height:none!important}.card.held>.scroll.rowsonly{overflow:visible!important}'});
  await page.waitForTimeout(150);
  await page.screenshot({path: file, fullPage: true});
  await tag.evaluate(n => n.remove());
}

async function signIn(page, theme) {
  await page.goto(base + '/admin/index.php');
  await page.fill('#in-name', 'tester');
  await page.type('#in-pass', pass);
  await Promise.all([page.waitForNavigation(), page.click('#in-go')]);
  await page.evaluate(t => {
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('acme.theme', t); } catch (e) { }
  }, theme);
  await settle(page);
}

(async () => {
  const browser = await chromium.launch(process.env.ACME_CHROME ? {executablePath: process.env.ACME_CHROME} : {});
  const out = {taken: [], errors: []};
  try {
    for (const theme of themes) for (const w of widths) {
      const dir = path.join(outdir, theme + '-' + w);
      fs.mkdirSync(dir, {recursive: true});
      const ctx = await browser.newContext({viewport: {width: w, height: 900}, bypassCSP: true,
                                            colorScheme: theme === 'light' ? 'light' : 'dark'});
      await ctx.addCookies([{name: 'acme_lang', value: 'en', url: base},
                            {name: 'acme_theme', value: theme, url: base}]);
      const page = await ctx.newPage();
      page.on('pageerror', e => out.errors.push(theme + ' ' + w + ': ' + String(e.message || e)));
      await signIn(page, theme);
      const tabs = await page.$$eval('.tabs button[data-tab]', bs => bs.map(b => b.dataset.tab));
      for (const tab of tabs) {
        await page.evaluate(t => document.querySelector('.tabs button[data-tab="' + t + '"]').click(), tab);
        await settle(page);
        if (tab !== 'settings') {
          if (wanted(tab)) {
            await shoot(page, path.join(dir, tab + '.png'));
            out.taken.push(theme + '-' + w + '/' + tab);
          }
          continue;
        }
        const panes = await page.$$eval('#ctl-nav button[data-pane]', bs => bs.map(b => b.dataset.pane));
        for (const pane of panes) {
          if (!wanted(pane) && !wanted('settings')) continue;
          await page.evaluate(p => document.querySelector('#ctl-nav button[data-pane="' + p + '"]').click(), pane);
          await settle(page);
          await shoot(page, path.join(dir, 'settings-' + pane + '.png'));
          out.taken.push(theme + '-' + w + '/settings-' + pane);
        }
      }
      await ctx.close();
    }
  } catch (e) {
    out.error = String(e && e.stack || e);
  }
  console.log(JSON.stringify(out));
  await browser.close();
  process.exit(out.error ? 1 : 0);
})();
