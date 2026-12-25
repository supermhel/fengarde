// The console opened before WS-3 answers, never reloaded: it says that it waits, recovers by itself, and shows the
// demo's alarm in the time range it starts with. Demo profile (no sign-in).
// Usage: node early_open.mjs [shotDir]
//   Start it while port 8080 answers but ws3-indexer does not, then start ws3-indexer.
//   FENGARDE_E2E_WAIT_S (default 120): how long the alarm may take. FENGARDE_E2E_EARLY=0: the stack is already up,
//   so only the alarm is checked.
import { BASE, launch } from "./lib.mjs";

const shotDir = process.argv[2] || "";
const EARLY = process.env.FENGARDE_E2E_EARLY !== "0";
const LIMIT = Number(process.env.FENGARDE_E2E_WAIT_S || 120) * 1000;
const IP = process.env.FEEDER_ATTACKER_IP || "198.51.100.23";
let failed = 0;
const ok = (name, cond, extra = "") => { if (!cond) failed++; console.log(`${cond ? "[ok]  " : "[FAIL]"} ${name}${extra ? "  " + extra : ""}`); };

const browser = await launch();
const page = await (await browser.newContext({ locale: "en-GB", viewport: { width: 1440, height: 900 } })).newPage();
let loads = 0;
const asked = [], seen = [], t0 = Date.now(), s = () => ((Date.now() - t0) / 1000).toFixed(1);
page.on("load", () => { loads++; });
page.on("request", (r) => { if (new URL(r.url()).pathname === "/api/auth/me") asked.push(Number(s())); });

await page.goto(`${BASE}/#/alarms`);
const row = page.locator("table.data tbody tr.clk", { hasText: IP }).first();
let view = "", waitText = "", alarm = null;
while (Date.now() - t0 < LIMIT && alarm === null) {
  const now = (await page.$("#u")) ? "sign-in page" : (await page.$(".nav a[href='#/alarms']")) ? "console" : "blank";
  if (now !== view) {
    seen.push(`${now}@${s()}`); view = now;
    if (now === "sign-in page") {
      waitText = await page.textContent(".banner");
      if (shotDir) await page.screenshot({ path: `${shotDir}/early-waiting.png` });
    }
  }
  if (await row.count()) alarm = s(); else await page.waitForTimeout(100);
}
if (shotDir) await page.screenshot({ path: `${shotDir}/early-end.png` });

if (EARLY) {
  ok("opened too early: the page says that it is waiting", /waiting/i.test(waitText) && !/reload/i.test(waitText), waitText.trim());
  const gaps = asked.slice(1).map((t, i) => t - asked[i]);
  ok("it asks again by itself, with a growing pause", gaps.length > 1 && gaps[gaps.length - 1] > gaps[0], `asked at ${asked.join(", ")} s`);
}
ok("the console opens without a reload", view === "console" && loads === 1, `${seen.join(" ")}; page loads: ${loads}`);
ok(`the demo alarm (${IP}) is in the table`, alarm !== null, alarm === null ? `none within ${LIMIT / 1000} s` : `after ${alarm} s`);
const range = view === "console" ? await page.locator('header select[aria-label="Time range"], header select').last().inputValue() : "";
ok("in the time range the console starts with", range === "24h", `range: ${range}`);
const n = asked.length;
await page.waitForTimeout(12_000);
ok("an answer ends the asking", view === "console" && asked.length === n, `${asked.length - n} more in 12 s`);
await browser.close();
process.exit(failed ? 1 : 0);
