// Checks the static demo build (docs/console) from a local static server, no backend needed.
//   python -m http.server 8737 --directory docs      (in another shell)
//   node demo.mjs [shotDir]
import { launch, sleep } from "./lib.mjs";

const URL = process.env.FENGARDE_DEMO_URL || "http://127.0.0.1:8737/console/";
const shotDir = process.argv[2] || "";
const res = [];
const ok = (n, c, x = "") => { res.push(c); console.log(`${c ? "[ok]  " : "[FAIL]"} ${n}${!c && x ? "  " + x : ""}`); };

const b = await launch();
const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-GB" });
const page = await ctx.newPage();
const errs = [], bad = [];
page.on("pageerror", (e) => errs.push(String(e).slice(0, 140)));
page.on("console", (m) => { if (m.type() === "error") errs.push(m.text().slice(0, 140)); });
page.on("response", (r) => { if (r.status() >= 400) bad.push(`${r.status()} ${r.url().slice(-60)}`); });
const shot = (n) => shotDir ? page.screenshot({ path: `${shotDir}/${n}.png` }) : null;

await page.goto(URL, { waitUntil: "load" });
await page.waitForSelector('.nav a[href="#/alarms"]', { timeout: 15000 });
await sleep(1500);
ok("demo: console renders with no sign-in", !!(await page.$(".shell .nav")) && !(await page.$("#u")));
ok("demo: badged as recorded lab data", (await page.textContent(".chip.demo")).toLowerCase().includes("recorded"));
ok("demo: starts quiet (no active alarms)", (await page.textContent(".banner")).toLowerCase().includes("no active alarms"));
ok("demo: no sign-out or classic link", !(await page.$("text=Sign out")) && !(await page.$("a.classic")));
await shot("demo-idle");

// replay the attack
const t0 = Date.now();
await page.click("button:has-text('Replay the attack')");
await sleep(700);
ok("replay: button shows progress and disables", (await page.textContent(".demo-bar")).includes("Replaying"));
await page.waitForSelector(".banner.active", { timeout: 20000 });
const tAlarm = Date.now() - t0;
ok(`replay: banner turns active after the alarms arrive (${(tAlarm / 1000).toFixed(1)} s)`, tAlarm > 1500 && tAlarm < 15000, String(tAlarm));
await page.waitForFunction(() => /Incidents\s*\d/.test(document.querySelector(".nav")?.textContent || "") || document.querySelector('.nav a[href="#/incidents"] .count'), null, { timeout: 20000 });
await sleep(800);
ok("replay: the incident appears in the nav", !!(await page.$('.nav a[href="#/incidents"] .count')));
await page.goto(URL + "#/incidents"); await sleep(1200);
await page.locator("table.data tbody tr.clk").first().click(); await sleep(900);
ok("incident detail shows the entity graph", !!(await page.$(".graph")));
{ // ADR-012 WP 9: product wording + the edge evidence panel on recorded data (entity edges only, no key links)
  const fp = await page.textContent(".faceplate");
  ok("graph is titled an entity graph with event-time evidence, never 'Causal graph'", fp.includes("entity graph with event-time evidence") && !/causal graph/i.test(fp));
  ok("recorded incident: links section says there is no key link", !!(await page.$(".links-empty")));
  await page.locator(".graph .gedge-g.pick").first().click(); await sleep(400);
  ok("edge click opens the panel: entity-linked, basis entity, not causal because it is an entity edge",
    (await page.getAttribute(".evidence-detail", "data-kind")) === "entity-linked" && (await page.textContent(".evidence-detail")).includes("Not causal because")
    && !!(await page.$('.evidence-detail li[data-reason="entityEdge"]')) && (await page.textContent(".evidence-detail")).includes("Evidence interval (ADR-011)"));
  await page.locator(".graph .gedge-g.pick").first().focus(); await page.keyboard.press("Enter"); await sleep(200);
  ok("edges are keyboard-reachable buttons", (await page.getAttribute(".graph .gedge-g.pick", "aria-pressed")) === "true");
  await shot("demo-edge-panel");
}
await page.locator("button.btn", { hasText: /build/i }).first().click(); await sleep(1500);
// the demo's packages carry no seals
const main1 = await page.textContent("main");
ok("evidence package builds: chain intact, seal not proven, never \"Verified\"", main1.includes("Hash chain intact") && /Seal not proven for (\d+) of \1 alerts and events/.test(main1) && !main1.includes("Verified"));
await shot("demo-incident");

// alarm faceplate, triage and a recorded NIS2 report
await page.goto(URL + "#/alarms"); await sleep(1200);
await page.locator("table.data tbody tr.clk").first().click(); await sleep(900);
await page.locator("button.btn.primary", { hasText: /acknowledge/i }).click(); await sleep(900);
ok("triage: acknowledge changes the status locally", (await page.textContent("main")).toLowerCase().includes("triaged"));
await page.locator("button.btn", { hasText: /NIS2/ }).click(); await sleep(900);
ok("NIS2 draft report comes from the recording", (await page.textContent(".report")).length > 200);
await shot("demo-alarm");

// admin writes are local only
await page.goto(URL + "#/inventory"); await sleep(1000);
const f = 'form[aria-label="Add device"]';
await page.fill(`${f} input[name=mac]`, "DE:AD:BE:EF:77:01"); await page.fill(`${f} input[name=hostname]`, "demo-plc");
await page.selectOption(`${f} select[name=sector]`, "datacenter"); await page.click(`${f} button.btn.primary`); await sleep(1200);
ok("add device works locally", (await page.textContent("table.data")).includes("demo-plc"));
await page.goto(URL + "#/settings"); await sleep(900);
ok("Settings lists recorded users", (await page.textContent("main")).includes("ui-admin"));
await page.goto(URL + "#/operations"); await sleep(1500);
ok("Operations says Prometheus is not part of the demo", (await page.textContent("main")).toLowerCase().includes("not reachable") || (await page.textContent("main")).toLowerCase().includes("prometheus"));
await page.goto(URL + "#/events"); await sleep(900);
ok("Events log explorer has rows", (await page.$$("table.data tbody tr")).length > 5);

// reset hides the attack again
await page.click("button:has-text('Reset')"); await sleep(1500);
ok("reset: quiet again", (await page.textContent(".banner")).toLowerCase().includes("no active alarms"));

// second scenario: AI agent -> OT (synthetic input, real pipeline output; see docs/guides/console-demo.md)
await page.selectOption(".demo-bar select", "ai-ot"); await sleep(600);
ok("ai-ot: badged synthetic input / real pipeline output", /synthetic/i.test(await page.textContent(".chip.demo")) && !(await page.textContent(".chip.demo")).toLowerCase().includes("recorded"));
ok("ai-ot: starts quiet", (await page.textContent(".banner")).toLowerCase().includes("no active alarms"));
await page.click("button:has-text('Replay the AI-to-OT chain')");
await page.waitForSelector(".banner.active", { timeout: 20000 });
await page.waitForFunction(() => document.querySelector('.nav a[href="#/incidents"] .count'), null, { timeout: 60000 });
await page.waitForFunction(() => document.querySelector(".demo-bar")?.textContent.includes("Replay again"), null, { timeout: 90000 });
await page.goto(URL + "#/alarms"); await sleep(1200);
const alarmText = await page.textContent("table.data");
const TITLES = ["n8n new webhook exposed", "n8n automation-platform activity outside business hours", "AI agent tool call carries a prompt-injection indicator",
  "AI agent tool call reached a non-allowlisted domain", "AI agent tool call accessed credential material", "Modbus/TCP write outside the expected address range"];
for (const t of TITLES) ok(`ai-ot alarm on screen: ${t}`, alarmText.includes(t));
ok("ai-ot: 7 alarms listed (2 Modbus writes)", (await page.$$("table.data tbody tr.clk")).length === 7);
let noVerdict = 0;
for (let i = 0; i < 7; i++) {
  await page.locator("table.data tbody tr.clk").nth(i).click(); await sleep(500);
  if (!/engine:\s*stub/i.test(await page.textContent(".faceplate"))) noVerdict++;
}
ok("ai-ot: every one of the 7 alarms shows an AI verdict naming the stub backend", noVerdict === 0, `${noVerdict} without`);
ok("ai-ot: bar discloses 12x speed-up and stub AI without a hover", /12x/.test(await page.textContent(".chip.demo")) && /stub/i.test(await page.textContent(".chip.demo")));
await page.goto(URL + "#/incidents"); await sleep(1200);
ok("ai-ot: two incidents (ip 7 members, actor 5)", (await page.$$("table.data tbody tr.clk")).length === 2 && (await page.textContent("table.data")).includes("10.20.0.50") && (await page.textContent("table.data")).includes("ot-engineer"));
await page.locator("table.data tbody tr.clk", { hasText: "10.20.0.50" }).first().click(); await sleep(900);
ok("ai-ot: incident detail shows the entity graph", !!(await page.$(".graph")));
ok("ai-ot: the actor's incident is listed as linked by a shared alert", /ot-engineer[\s\S]*linked by a shared alert/.test(await page.textContent(".related")));
await page.locator("button.btn", { hasText: /build/i }).first().click(); await sleep(1500);
ok("ai-ot: evidence package builds, hash chain intact", (await page.textContent("main")).includes("Hash chain intact"));
await page.locator("select[aria-label='Incident report']").selectOption("en"); await page.locator("button.btn", { hasText: /^Report$/ }).click(); await sleep(1200);
ok("ai-ot: incident NIS2 report (EN) from the pipeline", (await page.textContent(".report")).length > 300);
await shot("demo-ai-ot-incident");
await page.goto(URL + "#/alarms"); await sleep(1000);
await page.locator("table.data tbody tr.clk", { hasText: "Modbus" }).first().click(); await sleep(900);
await page.locator("button.btn", { hasText: /NIS2/ }).click(); await sleep(900);
ok("ai-ot: alarm NIS2 draft (EN)", (await page.textContent(".report")).length > 200);
await page.click('.top .seg button:has-text("DE")'); await sleep(500);
await page.locator("select[aria-label='NIS2 language']").selectOption("de"); await sleep(900);
const de = await page.textContent(".report");
ok("ai-ot: alarm NIS2 draft (DE) is German", de.length > 200 && /Meldung|Vorfall|Sicherheitsvorfall|Frühwarnung/.test(de), de.slice(0, 80));
await page.goto(URL + "#/incidents"); await sleep(1000);
await page.locator("table.data tbody tr.clk", { hasText: "10.20.0.50" }).first().click(); await sleep(900);
await page.locator("button.btn", { hasText: /Erstellen/ }).first().click(); await sleep(1500);
ok("ai-ot DE: evidence reads Hash-Kette intakt", (await page.textContent("main")).includes("Hash-Kette intakt"));
await shot("demo-ai-ot-de");
await page.click('.top .seg button:has-text("EN")'); await sleep(300);

// third scenario: key-linked process tree (synthetic keyed storyline, real pipeline; scope asserted = shipped default)
await page.selectOption(".demo-bar select", "keyed"); await sleep(600);
ok("keyed: badged synthetic input, discloses scope asserted", /synthetic/i.test(await page.textContent(".chip.demo")) && /scope asserted/i.test(await page.textContent(".chip.demo")));
await page.click("button:has-text('Replay the process tree')");
await page.waitForFunction(() => document.querySelector(".demo-bar")?.textContent.includes("Replay again"), null, { timeout: 120000 });
await page.goto(URL + "#/incidents"); await sleep(1200);
await page.locator("table.data tbody tr.clk", { hasText: "wks-leg-12" }).first().click(); await sleep(1200);
const kinds = await page.$$eval("table.links tbody tr .kind-tag", (els) => els.map((e) => e.textContent));
ok(`keyed: the incident lists its key links (${kinds.length}), all key-linked, none causal`, kinds.length >= 1 && kinds.every((k) => k === "key-linked"), kinds.join(","));
await page.locator("table.links tbody tr.clk").first().click(); await sleep(400);
const panel = await page.textContent(".evidence-detail");
ok("keyed: link panel shows kind key-linked, basis process tree, scope asserted, order forward",
  (await page.getAttribute(".evidence-detail", "data-kind")) === "key-linked" && panel.includes("process tree") && panel.includes("asserted:") && panel.includes("forward:"), panel.slice(0, 200));
const keyTitle = await page.getAttribute(".evidence-detail ul.keys code", "title");
const keyText = await page.textContent(".evidence-detail ul.keys code");
ok("keyed: the key is shown hashed and shortened (8 of 16 hex), with namespace and roles", /^[0-9a-f]{16}$/.test(keyTitle || "") && keyText === keyTitle.slice(0, 8) + "…" && panel.includes("process") && panel.includes("self → parent"));
ok("keyed: 'not causal because' names the asserted scope", panel.includes("Not causal because") && !!(await page.$('.evidence-detail li[data-reason="scopeAsserted"]')));
ok("keyed: the panel names the member alerts behind both ends", (panel.match(/Alerts:/g) || []).length === 2);
await shot("demo-keyed-link");
await page.locator("table.links tbody tr.clk").nth(1).focus(); await page.keyboard.press("Enter"); await sleep(300);
ok("keyed: link rows are keyboard-selectable", (await page.locator("table.links tbody tr.clk").nth(1).getAttribute("aria-selected")) === "true");
await page.click('.top .seg button:has-text("DE")'); await sleep(500);
const panelDe = await page.textContent(".evidence-detail");
ok("keyed DE: panel in German, kind term verbatim", panelDe.includes("Nicht kausal, weil") && panelDe.includes("Prozessbaum") && panelDe.includes("key-linked") && (await page.textContent(".faceplate")).includes("Entitätsgraph mit Ereigniszeit-Belegen"));
await shot("demo-keyed-link-de");
await page.click('.top .seg button:has-text("EN")'); await sleep(300);
await page.locator(".graph .gedge-g.pick").first().click(); await sleep(300);
ok("keyed: an edge of the same incident stays entity-linked", (await page.getAttribute(".evidence-detail", "data-kind")) === "entity-linked");
await page.selectOption(".demo-bar select", "lab"); await sleep(600);
ok("scenario switch back: lab is quiet and recorded again", (await page.textContent(".banner")).toLowerCase().includes("no active alarms") && (await page.textContent(".chip.demo")).toLowerCase().includes("recorded"));
await page.goto(URL + "?scenario=ai-ot#/overview"); await sleep(1500);
ok("?scenario=ai-ot opens the second scenario", /synthetic/i.test(await page.textContent(".chip.demo")));
await page.selectOption(".demo-bar select", "lab"); await sleep(400);

// German
await page.click('.top .seg button:has-text("DE")'); await sleep(500);
ok("DE: demo bar and nav translate", (await page.textContent(".demo-bar")).includes("Angriff") && (await page.textContent(".nav")).includes("Alarme"));

await page.setViewportSize({ width: 390, height: 844 });
for (const r of ["overview", "alarms", "incidents", "events", "coverage", "sources", "inventory", "operations", "audit", "settings"]) {
  await page.goto(URL + "#/" + r); await sleep(500);
  if (!(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1))) { ok(`mobile: #/${r} no horizontal overflow`, false); }
}
// the second scenario carries the longest badge ("... · 12x faster · stub AI"): it must wrap, not scroll the page, in DE and EN
for (const sc of ["ai-ot", "keyed"]) {
await page.selectOption(".demo-bar select", sc); await sleep(400);
for (const lg of ["DE", "EN"]) {
  await page.click(`.top .seg button:has-text("${lg}")`); await sleep(400);
  for (const r of ["overview", "alarms"]) {
    await page.goto(URL + "#/" + r); await sleep(500);
    const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
    const chipFits = await page.evaluate(() => { const c = document.querySelector(".chip.demo").getBoundingClientRect(); return c.left >= 0 && c.right <= window.innerWidth + 1; });
    ok(`mobile ${sc} ${lg}: #/${r} no horizontal overflow and the disclosure chip is fully visible`, fits && chipFits);
  }
}
}
ok("demo: no uncaught errors and no failed requests", errs.length === 0 && bad.length === 0, errs.concat(bad).join(" | "));
await b.close();
const failed = res.filter((r) => !r).length;
console.log(`${res.length - failed}/${res.length} passed`);
process.exit(failed ? 1 : 0);
