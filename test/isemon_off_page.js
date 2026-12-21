const { chromium } = require('playwright');
(async () => {
  const [base, pass] = process.argv.slice(2);
  const lang = 'en';
  const browser = await chromium.launch();
  const errs = [];
  const ctx = await browser.newContext({viewport: {width: 1500, height: 1300}});
  await ctx.addCookies([{name: 'acme_lang', value: lang || 'en', url: base}]);
  const page = await ctx.newPage();
  page.on('pageerror', e => errs.push(String(e.message || e)));
  page.on('console', m => { if (m.type() === 'error') errs.push('console: ' + m.text()); });
  await page.goto(base + '/admin/index.php');
  await page.fill('#in-name', 'tester'); await page.type('#in-pass', pass);
  await Promise.all([page.waitForNavigation(), page.click('#in-go')]);
  await page.waitForTimeout(1500);
  await page.goto(base + '/admin/index.php#settings/isemon'); await page.waitForTimeout(3000);
  const btn = page.locator('.is-off-bar button');
  const before = await btn.count();
  var listed = -1, after = -1;
  if (before) {
    await btn.first().click(); await page.waitForTimeout(800);
    listed = await page.locator('.is-off-list li').count();
    await page.locator('.modal button.danger').last().click(); await page.waitForTimeout(600); await page.locator('.modal button.danger').last().click(); await page.waitForTimeout(4000);
    after = await page.locator('.is-off-bar').count();
  }
  console.log(JSON.stringify({before, listed, after, errs}));
  await browser.close();
})();
