// When does an alert become visible in the console page itself? Opens the console like a user (default view, default
// range), keeps the page open and notes the first moment the given text is visible. The page polls on its own timer.
// node console_time.cjs <text> <t0 epoch ms> <limit s> [screenshot.png]
const { chromium } = require('playwright');
const [text, t0s, limit, shot] = [process.argv[2], Number(process.argv[3]), Number(process.argv[4]), process.argv[5]];
const BASE = process.env.FENGARDE_URL || 'http://127.0.0.1:8080';
const el = () => Math.round((Date.now() - t0s) / 100) / 10;
(async () => {
  const b = await chromium.launch(); const page = await b.newPage({ viewport: { width: 1440, height: 900 } });
  const out = { text, page_up_s: null, reloads_needed: 0, usable_s: null, visible_s: null };
  while (el() < limit) {
    try { const r = await page.goto(BASE + '/', { timeout: 3000, waitUntil: 'domcontentloaded' }); if (r && r.ok()) { out.page_up_s = el(); break; } } catch { }
    await new Promise(r => setTimeout(r, 250));
  }
  while (el() < limit) {
    const s = await page.evaluate((t) => ({ hit: document.body.innerText.includes(t), live: !!document.querySelector('select option[value="30d"]'), dead: document.body.innerText.includes('reload this page') }), text).catch(() => ({}));
    if (s.live && out.usable_s === null) out.usable_s = el();
    if (s.dead) { out.reloads_needed++; await new Promise(r => setTimeout(r, 1000)); await page.reload({ timeout: 3000, waitUntil: 'domcontentloaded' }).catch(() => { }); continue; }   // the page asks for a reload and does not retry by itself
    if (s.hit) { out.visible_s = el(); break; }
    await new Promise(r => setTimeout(r, 100));
  }
  out.ranges = {};
  if (out.visible_s === null) for (const r of ['1h', '7d', '30d']) {   // not in the default range: try every range the console offers
    try { await page.selectOption('select:has(option[value="30d"])', r, { timeout: 3000 }); await page.waitForTimeout(2500); out.ranges[r] = await page.evaluate((t) => document.body.innerText.includes(t), text); } catch (e) { out.ranges[r] = String(e).slice(0, 80); }
  }
  out.banner = await page.evaluate(() => (document.querySelector('.banner') || {}).innerText || '').catch(() => '');
  if (shot) await page.screenshot({ path: shot }).catch(() => { });
  console.log(JSON.stringify(out)); await b.close();
})();
