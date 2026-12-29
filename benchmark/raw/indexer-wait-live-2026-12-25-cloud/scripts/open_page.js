// A console page that a person had open before the indexer went away. Usage: open_page.js <flag file> <picture prefix>
// Opens the alarm list, waits until the flag file exists, then reads the page again and walks through four views.
const { chromium } = require('playwright'); const fs = require('fs');
const text = async p => (await p.innerText('body')).replace(/\s+/g, ' ').slice(0, 700);
(async () => {
  const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1280, height: 800 } });
  await p.goto('http://127.0.0.1:8080/#/alarms'); await p.waitForTimeout(5000); console.log('BEFORE:', await text(p));
  fs.writeFileSync(process.argv[2] + '.ready', '');
  while (!fs.existsSync(process.argv[2])) await p.waitForTimeout(300);
  await p.waitForTimeout(12000); console.log('OPEN PAGE, INDEXER GONE:', await text(p)); await p.screenshot({ path: process.argv[3] + '-open-alarms.png' });
  for (const v of ['overview', 'incidents', 'coverage', 'inventory']) { await p.evaluate(h => { location.hash = '#/' + h; }, v); await p.waitForTimeout(4000); console.log('VIEW ' + v + ':', await text(p)); }
  await p.reload(); await p.waitForTimeout(5000); console.log('AFTER RELOAD:', await text(p)); await p.screenshot({ path: process.argv[3] + '-reloaded.png' });
  await b.close();
})().catch(e => { console.log('failed:', String(e).slice(0, 300)); process.exit(1); });
