// Live burst -> visible in the open console page. Sends 12 failed SSH logins (now, own source address per burst) as
// syslog datagrams to WS-1 and notes (a) the first time the alert is in OpenSearch, (b) the first time the address is
// visible on the console's start page, which nobody reloads. Send phase is random against the page's 10 s poll.
// node console_burst.cjs <bursts> <first host octet> <out.jsonl> [screenshot.png]
const { chromium } = require('playwright'); const dgram = require('dgram'); const fs = require('fs');
const [n, oct, out, shot] = [Number(process.argv[2]), Number(process.argv[3]), process.argv[4], process.argv[5]];
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const inOS = async (ip) => { try {
  const r = await fetch(`http://127.0.0.1:9200/alerts-*/_search?size=1&q=src_endpoint.ip:%22${ip}%22`); const j = await r.json();
  return j.hits.total.value > 0; } catch { return false; } };
(async () => {
  const b = await chromium.launch(); const page = await b.newPage({ viewport: { width: 1440, height: 900 } });
  await page.goto('http://127.0.0.1:8080/', { waitUntil: 'networkidle' }); await sleep(1500);
  const sock = dgram.createSocket('udp4');
  for (let k = 0; k < n; k++) {
    const ip = `203.0.113.${oct + k}`; await sleep(Math.random() * 10000);
    const t0 = Date.now(); const el = () => Math.round((Date.now() - t0) / 10) / 100;
    for (let i = 0; i < 12; i++) {
      const d = new Date(); const ts = d.toUTCString().slice(8, 11) + ' ' + String(d.getUTCDate()).padStart(2) + ' ' + d.toISOString().slice(11, 19);
      sock.send(`<38>${ts} db01 sshd[2154]: Failed password for invalid user admin from ${ip} port 51000 ssh2`, 5514, '127.0.0.1');
    }
    const rec = { sent_utc: new Date(t0).toISOString(), ip, opensearch_s: null, console_s: null };
    const os = (async () => { while (el() < 40) { if (await inOS(ip)) { rec.opensearch_s = el(); return; } await sleep(50); } })();
    while (el() < 40) { if (await page.evaluate((t) => document.body.innerText.includes(t), ip)) { rec.console_s = el(); break; } await sleep(50); }
    await os; fs.appendFileSync(out, JSON.stringify(rec) + '\n'); console.log(JSON.stringify(rec));
  }
  if (shot) await page.screenshot({ path: shot }); sock.close(); await b.close();
})();
