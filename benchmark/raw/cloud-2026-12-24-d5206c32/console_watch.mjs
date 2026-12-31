// Watches the real console in a real browser during `docker compose up` (used by demo_timing.py).
// Prints one JSON line per event: {"t": <epoch ms>, "ev": "..."}.
//   page A "left open": opened at #/alarms as soon as :8080 answers, never reloaded (the console polls every 10 s)
//   page B "opened":    opened when the console's own API first returns the alert for gte=0, then reloaded every 2 s
// A row is the selector check.mjs opens an alarm with: table.data tbody tr.clk
import { launch, BASE, sleep } from "../../../tools/console_e2e/lib.mjs";

const ROW = "table.data tbody tr.clk";
const say = (ev, extra = {}) => console.log(JSON.stringify({ t: Date.now(), ev, ...extra }));
const answers = async (url) => { try { const r = await fetch(url); return r.ok ? await r.json().catch(() => ({})) : null; } catch { return null; } };
const up = async () => { try { return (await fetch(BASE + "/")).ok; } catch { return false; } };

const browser = await launch();
const newPage = async () => (await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-GB" })).newPage();
const rowText = async (p) => p.$$eval(ROW, (r) => (r.length ? r[0].textContent.trim().slice(0, 200) : "")).catch(() => "");

async function leftOpen() {
  while (!(await up())) await sleep(500);
  say("console-answers");
  const p = await newPage();
  await p.goto(`${BASE}/#/alarms`);
  let view = "";
  for (;;) {
    const now = (await p.$("#u")) ? "sign-in page" : (await p.$(".nav a[href='#/alarms']")) ? "console" : "blank";
    if (now !== view) { say("left-open-shows", { view: now }); view = now; }
    const row = await rowText(p);
    if (row) { say("left-open-alarm-row", { row }); return; }
    await sleep(250);
  }
}

async function opened() {
  for (;;) {
    const j = await answers(`${BASE}/api/alerts?gte=0`);
    if (j?.hits?.hits?.length) break;
    await sleep(500);
  }
  say("api-has-alert");
  const p = await newPage();
  for (let n = 1; ; n++) {
    await p.goto(`${BASE}/#/alarms`);
    if (n > 1) await p.reload();
    for (let i = 0; i < 20; i++) {
      const row = await rowText(p);
      if (row) { say("opened-alarm-row", { row, loads: n }); return; }
      await sleep(100);
    }
    if (n % 10 === 0) say("opened-no-row-yet", { loads: n, title: ((await p.textContent("main h1").catch(() => "")) || "").trim() });
  }
}

process.on("SIGTERM", () => { say("stopped"); process.exit(0); });
await Promise.all([leftOpen(), opened()]);
say("both-seen");
await browser.close();
