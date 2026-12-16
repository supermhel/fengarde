// Operations view with Prometheus running: the panel must show real targets and numbers, not the unreachable note.
// Needs: docker compose -f infra/docker-compose.yml --profile observability up -d --no-deps prometheus  (wait ~30 s for scrapes)
// Usage: node prom.mjs [screenshotPath]
import { execFileSync } from "node:child_process";
import path from "node:path";
import { creds, launch, login, sleep, BASE, REPO } from "./lib.mjs";

// The expected targets are the ones infra/prometheus.yml scrapes (eight since ws10-sealer, 2026-12-08), not a
// hard-coded count: a new service then has to show up in the panel too. tools/prom_targets.py reads them with a
// YAML parse, the same list ci.yml's wait step counts, so quoting, comments and flow lists cannot drop one.
// Frozen: a later write to the list throws (module code is strict) instead of quietly shrinking what is checked.
const TARGETS = Object.freeze(JSON.parse(execFileSync(process.env.PYTHON || "python", [path.join(REPO, "tools", "prom_targets.py")], { encoding: "utf8" })));
if (TARGETS.length === 0) throw new Error("no scrape targets found in infra/prometheus.yml");
const shot = process.argv[2] || "";
const C = creds();
const browser = await launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, locale: "en-GB" });
const page = await ctx.newPage();
const promCalls = [];
page.on("response", (r) => { if (r.url().includes("/api/prom/")) promCalls.push(`${r.status()} ${new URL(r.url()).pathname}`); });
await login(page, C.admin);
await page.goto(`${BASE}/#/operations`); await sleep(4000);
const text = await page.textContent("main");
const results = [];
const ok = (n, c, x = "") => { results.push(!!c); console.log(`${c ? "[ok]  " : "[FAIL]"} ${n}${!c && x ? "  " + x : ""}`); };
ok("Prometheus API answered 200 (targets and queries)", promCalls.length >= 2 && promCalls.every((c) => c.startsWith("200")), promCalls.join(", "));
ok("panel no longer says Prometheus is unreachable", !/not reachable|unreachable/i.test(text));
// textContent joins the cells with no separator ("ws1-collectors:8001up..."), so end the port with (?!\d), not \b.
const rows = await page.$$eval("tr", (trs) => trs.map((t) => t.textContent || "").filter((t) => /[A-Za-z][A-Za-z0-9._-]*:\d{2,5}(?!\d)/.test(t)));
const missing = TARGETS.filter((t) => !rows.some((r) => r.includes(t)));
ok(`panel lists the ${TARGETS.length} scrape targets of infra/prometheus.yml, all up`,
  rows.length === TARGETS.length && missing.length === 0 && rows.every((r) => /up/.test(r) && !/down/i.test(r)),
  `${rows.length} rows${missing.length ? `, missing: ${missing.join(", ")}` : ""}`);
if (shot) await page.screenshot({ path: shot, fullPage: true });
await browser.close();
console.log(`${results.filter(Boolean).length}/${results.length} passed`);
process.exit(results.every(Boolean) ? 0 : 1);
