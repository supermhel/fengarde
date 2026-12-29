// What a user sees who opens the console the moment `docker compose up -d` returns, without ever reloading.
import { launch, BASE } from "../../../tools/console_e2e/lib.mjs";
const t0 = Number(process.argv[2]) * 1000, s = () => ((Date.now() - t0) / 1000).toFixed(1);
const b = await launch(); const p = await (await b.newContext({ locale: "en-GB" })).newPage();
const opened = s(); await p.goto(`${BASE}/#/alarms`); let view = "", out = [], row = null;
const end = Date.now() + 30000;
while (Date.now() < end && !row) {
  const now = (await p.$("#u")) ? "sign-in page" : (await p.$(".nav a[href='#/alarms']")) ? "console" : "blank";
  if (now !== view) { out.push(`${now}@${s()}`); view = now; }
  if (await p.$("table.data tbody tr.clk")) row = s(); else await p.waitForTimeout(100);
}
console.log(`opened@${opened}\t${out.join(" ")}\tfirst row: ${row ?? "none within 30 s, page never reloaded"}`); await b.close();
