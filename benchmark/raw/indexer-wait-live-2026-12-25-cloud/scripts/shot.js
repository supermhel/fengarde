// What a person sees in the console: text and picture of the start page and the alarm list.
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1 });
  await p.goto('http://127.0.0.1:8080/'); await p.waitForTimeout(6000);
  console.log('START PAGE:', (await p.innerText('body')).replace(/\s+/g, ' ').slice(0, 1500));
  await p.screenshot({ path: process.argv[2] + '-start.png' });
  const links = await p.$$eval('a[href]', as => as.map(a => a.getAttribute('href') + '=' + a.innerText.trim()).slice(0, 30)); console.log('LINKS:', links.join(' ; '));
  const al = p.getByRole('link', { name: /alarm|alert/i }).first();
  if (await al.count()) { await al.click(); await p.waitForTimeout(5000); console.log('ALARMS:', (await p.innerText('body')).replace(/\s+/g, ' ').slice(0, 1500)); await p.screenshot({ path: process.argv[2] + '-alarms.png' }); }
  await b.close();
})().catch(e => { console.log('shot failed:', String(e).slice(0, 300)); process.exit(1); });
