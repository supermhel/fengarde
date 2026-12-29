// Opens every incident of FENGARDE_E2E_IDS (a JSON list) in the real console, as an analyst: entity graph, evidence
// package, report, then its member alert with triage and report. Any API answer >= 400 fails it.
// Started by `python services/ws7-dashboard/live_id_routes_check.py --console`, which seeds the ids.
import { BASE, creds, launch, login } from "./lib.mjs";

const IDS = JSON.parse(process.env.FENGARDE_E2E_IDS || "[]");
if (!IDS.length) { console.error("[FAIL] FENGARDE_E2E_IDS holds no id"); process.exit(1); }
const fails = [];
const browser = await launch();
const page = await (await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-GB" })).newPage();
let where = "sign-in", answers = 0;
page.on("pageerror", (e) => fails.push(`${where}: ${String(e).slice(0, 160)}`));
page.on("response", (r) => {
  if (!r.url().includes("/api/") || where === "sign-in") return;
  answers += 1;
  if (r.status() >= 400) fails.push(`${where}: ${r.status()} ${r.url().slice(BASE.length)}`);
});
await login(page, creds().analyst);
const plate = page.locator("aside.faceplate");
/** One click and the answer of the one request it causes. */
const press = async (name, part) => {
  const [r] = await Promise.all([page.waitForResponse((x) => x.url().includes(part), { timeout: 10000 }),
    plate.getByRole("button", { name, exact: true }).first().click()]);
  return r.ok();
};
for (const id of IDS) {
  try {
    where = `incident ${id}`;
    // Through the list, as an analyst does it, not by typing the address.
    await page.click('.nav a[href="#/incidents"]');
    const graph = page.waitForResponse((r) => r.url().includes("/graph"), { timeout: 10000 });
    await page.locator("table.data tr.clk").filter({ has: page.getByText(id, { exact: true }) }).click();
    if ((await (await graph).json()).incident_id !== id) fails.push(`${where}: another incident's graph`);
    if ((await plate.locator("dd.mono").first().textContent()) !== id) fails.push(`${where}: another incident is open`);
    await press("Build + verify", "/evidence");
    await plate.locator(".ok-text").first().waitFor({ timeout: 10000 });
    await press("Report", "/report");
    where = `alert ${id}`;
    await plate.locator("a.tag").first().click();
    await page.waitForFunction(() => location.hash.startsWith("#/alarms/"));
    await plate.locator("textarea.note-in").fill(`note of ${id}`);
    await press("Acknowledge", "/triage");
    await press("Report", "/report");
  } catch (e) { fails.push(`${where}: ${String(e).split("\n")[0].slice(0, 200)}`); }
}
await browser.close();
if (answers < IDS.length * 5) fails.push(`only ${answers} API answers seen`);
if (fails.length) { console.log(`[FAIL] console: ${fails.length} problem(s)`); fails.slice(0, 40).forEach((f) => console.log("   -", f)); process.exit(1); }
console.log(`[OK] console: ${IDS.length} incidents opened with graph, evidence and report, and their alerts triaged; ${answers} API answers, none an error`);
