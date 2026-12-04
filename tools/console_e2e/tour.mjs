// Records the console tour video against the live stack (1280x720) with English and German captions. Includes a REAL
// attack sent over UDP 5514 while recording: quiet banner -> attack -> alarm -> incident -> evidence.
// Usage: node tour.mjs <outDir>   -> <outDir>/fengarde-console-tour.{mp4,jpg,en.vtt,de.vtt}
// Captions say only what the register (docs/claims.yml) holds: the incident join is entity-linked, not causal, and the
// evidence package is a hash chain rebuilt and checked when it is served, not a signed or tamper-proof record.
import { spawn } from "node:child_process";
import path from "node:path";
import { BASE, REPO, creds, launch, sleep } from "./lib.mjs";
import { record, showVerified } from "./tourlib.mjs";

const out = process.argv[2];
if (!out) { console.error("usage: node tour.mjs <outDir>"); process.exit(2); }
const C = creds();
const TRAFFIC = path.join(REPO, "tools", "console_tour_traffic.py");
const ATTACKER = "203.0.113.99";

// ---- pre-step (not recorded): close open high alarms so the banner starts quiet ----
{
  const browser = await launch();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(BASE + "/"); await page.waitForSelector("#u");
  await page.fill("#u", C.admin[0]); await page.fill("#p", C.admin[1]); await page.click("form button.btn.primary");
  await page.waitForSelector(".nav a[href=\"#/alarms\"]");
  const csrf = (await (await page.request.get(`${BASE}/api/auth/me`)).json()).csrf_token;
  const al = await (await page.request.get(`${BASE}/api/alerts?gte=0`)).json();
  let closed = 0;
  for (const h of al.hits?.hits || []) {
    const a = h._source;
    if (["high", "critical"].includes(String(a.level).toLowerCase()) && !["closed", "false_positive"].includes(a.triage?.status)) {
      const r = await page.request.post(`${BASE}/api/triage/alerts/${a.alert_id}/triage`, { data: { status: "closed", note: "lab alarm from an earlier run" }, headers: { "X-CSRF-Token": csrf } });
      if (r.ok()) closed++;
    }
  }
  console.log("pre-step: closed", closed, "earlier lab alarms");
  await ctx.close();
  await browser.close();
}

let proc;
await record("fengarde-console-tour", out, async ({ page, sleep: wait, glide, clickOn, typeInto, nav, cue }) => {
  cue("Sign in to the console (RBAC on, local lab stack).", "Anmeldung an der Konsole (RBAC an, lokaler Laborstack).");
  await page.goto(BASE + "/"); await page.waitForSelector("#u"); await wait(2200);
  await glide(900, 300, 30); await wait(600);
  await typeInto("#u", C.admin[0]);
  await typeInto("#p", C.admin[1], 60);
  await wait(500);
  await clickOn(page.locator("form button.btn.primary"), 400);
  await page.waitForSelector(".nav a[href=\"#/alarms\"]", { timeout: 20000 });
  cue("Overview: the alarm banner is quiet.", "Übersicht: das Alarmbanner ist ruhig.");
  await wait(2800);

  // ---- the attack: real UDP traffic into WS-1 while we watch the pipeline ----
  await nav("operations", 1500);
  cue("A lab script sends an SSH brute force and a DNS burst from one address over UDP syslog 5514.",
      "Ein Laborskript schickt einen SSH-Brute-Force und einen DNS-Schwall von einer Adresse über UDP-Syslog 5514.");
  proc = spawn("python", [TRAFFIC, "127.0.0.1", "5514", ATTACKER], { stdio: "ignore" });
  const t0 = Date.now();
  while (Date.now() - t0 < 70000) {
    if (await page.$(".banner.active")) break;
    await glide(380 + Math.random() * 500, 300 + Math.random() * 200, 18);
    await wait(1400);
  }
  await wait(1500);
  cue("Each line reached its own parser and the rules fired: the banner shows the alarm.",
      "Jede Zeile kam bei ihrem eigenen Parser an, die Regeln schlugen an: das Banner zeigt den Alarm.");
  await nav("overview", 3200);
  await clickOn(page.locator(".banner .btn"), 2600);   // Open top alarm
  cue("The alarm: why it fired and the events behind it.", "Der Alarm: warum er auslöste und welche Ereignisse dahinterstehen.");
  await clickOn(page.locator("button.btn.primary", { hasText: /acknowledge/i }), 1800).catch(() => {});

  await nav("incidents", 1800);
  cue("WS-8 grouped the alarms from this source address into one incident, across two MITRE tactics (entity-linked, not causal).",
      "WS-8 fasst die Alarme dieser Quelladresse zu einem Vorfall zusammen, über zwei MITRE-Taktiken (über Entitäten verknüpft, nicht kausal).");
  await clickOn(page.locator("table.data tbody tr.clk").first(), 6500);   // long enough to read the entity-linked caption
  cue("The evidence package: a hash chain over the incident's alerts, events and graph, rebuilt and checked when it is served.",
      "Das Beweispaket: eine Hash-Kette über Alarme, Ereignisse und Graph des Vorfalls, bei jeder Ausgabe neu gebaut und geprüft.");
  await clickOn(page.locator("button.btn", { hasText: /build/i }).first(), 600);
  await showVerified(page, wait);

  await nav("events", 1500);
  cue("The log explorer: the attacker's raw lines and their OCSF form.", "Der Log-Explorer: die Rohzeilen des Angreifers und ihre OCSF-Form.");
  await typeInto('input[type=search]', `ip:${ATTACKER} class:4002`, 55);
  await wait(1800);
  await clickOn(page.locator("table.data tbody tr").first(), 1600);
  await clickOn(page.locator("button", { hasText: /^OCSF$/ }).first(), 2600);

  cue("Coverage: the rules the stack loaded and their MITRE tags.", "Abdeckung: die geladenen Regeln und ihre MITRE-Tags.");
  await nav("coverage", 3000);
  cue("Sources: how to connect a device, for example rsyslog on a Linux host.", "Quellen: ein Gerät anbinden, zum Beispiel rsyslog auf einem Linux-Host.");
  await nav("sources", 1600);
  await clickOn(page.locator("button", { hasText: /rsyslog/i }).first(), 3200);

  cue("Inventory: an admin adds a device.", "Inventar: ein Admin legt ein Gerät an.");
  await nav("inventory", 1800);
  const mac = "DE:AD:BE:EF:20:02"; // fixed: re-recording updates this device instead of adding a duplicate
  await typeInto('form[aria-label="Add device"] input[name=mac]', mac, 45);
  await typeInto('form[aria-label="Add device"] input[name=hostname]', "plc-line-2", 45);
  await typeInto('form[aria-label="Add device"] input[name=ip]', "10.20.0.14", 45);
  await page.locator('form[aria-label="Add device"] select[name=sector]').selectOption("datacenter");
  await clickOn(page.locator('form[aria-label="Add device"] button.btn.primary'), 2400);

  cue("Operations and settings.", "Betrieb und Einstellungen.");
  await nav("operations", 2600);
  await nav("settings", 2800);
  cue("The console in German, then in the dark theme.", "Die Konsole auf Deutsch, dann im dunklen Design.");
  await clickOn(page.locator('.top .seg button:has-text("DE")'), 2200);
  await nav("overview", 1800);
  await clickOn(page.locator(".top .icon-btn"), 3200);
  await clickOn(page.locator('.top .seg button:has-text("EN")'), 1500);
}, { posterAt: 40 });
console.log("attack process exit", proc?.exitCode);
