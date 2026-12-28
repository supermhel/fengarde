// Checks the GitHub Pages site (docs/: landing, three audience pages, /claims, /reproduce, /demo, /rules, /attack) from a
// local static server, including the embedded demo console (docs/console/, git-ignored:
// run `npm run build:demo` in services/ws7-dashboard/app first) and both replays.
//   python -m http.server 8737 --directory docs      (in another shell)
//   node pages.mjs [shotDir]
// What CI checks without a browser lives in tools/build_site.py --check (strings complete in both languages,
// counts from the repo, no third-party loads, repo links exist). This script checks what only a browser can see.
import { launch, sleep } from "./lib.mjs";

const URL = (process.env.FENGARDE_PAGES_URL || "http://127.0.0.1:8737/").replace(/\/?$/, "/");
const shotDir = process.argv.slice(2).find((a) => !a.startsWith("--")) || "";
const PAGES = ["", "evaluators/", "mittelstand/", "mssp/", "claims/", "reproduce/", "demo/", "rules/", "attack/"];
const H1_DE = { "": "Nachweis-Pipeline", "evaluators/": "In einer Minute", "mittelstand/": "IT und OT", "mssp/": "Ein Stack", "claims/": "Jede Aussage", "reproduce/": "Selbst nachprüfen", "demo/": "Zusehen", "rules/": "Regeln, alle aufgelistet", "attack/": "ATT&CK-Abdeckung" };
const TRAIN = /\b(on time|cancelled|departures?|replacement service|on request|pünktlich|fällt aus|Abfahrt|Gleis|Ersatzverkehr)\b/i;
// wording the register does not support: the chain is rebuilt per request and unsigned; the audit log is append-only
const OVERCLAIM = /tampered copy fails|manipulierte Kopie fällt|tamper-proof|fälschungssicher|immutable|unveränderlich/i;
const STATUSES = ["PASS", "FAIL", "INSUFFICIENT", "NOT TESTED", "AHEAD-OF-EVIDENCE"];
const res = [];
const ok = (n, c, x = "") => { res.push(c); console.log(`${c ? "[ok]  " : "[FAIL]"} ${n}${!c && x ? "  " + x : ""}`); };
const b = await launch();
// board cells that just flapped render spaces as &nbsp;: compare text with plain spaces
const text = async (page, sel) => ((await page.textContent(sel)) || "").replace(/\u00a0/g, " ");

async function playVideo(page, sel) {
  return page.evaluate(async (s) => {
    const el = document.querySelector(s); el.muted = true; el.preload = "auto"; el.load();
    await new Promise((r) => { if (el.readyState >= 2) r(); else { el.onloadeddata = r; setTimeout(r, 9000); } });
    let played = false; try { await el.play(); await new Promise((r) => setTimeout(r, 1200)); played = el.currentTime > 0.4; el.pause(); } catch (e) { played = String(e); }
    // captions: an English (default) and a German track, each a WebVTT file the page can load
    const tracks = [];
    for (const t of el.querySelectorAll("track")) {
      const body = await fetch(t.src).then((r) => (r.ok ? r.text() : "")).catch(() => "");
      tracks.push(`${t.srclang}${t.default ? "*" : ""}:${/^WEBVTT/.test(body) && body.includes(" --> ") ? "ok" : "bad"}`);
    }
    const captions = tracks.join(",") === "en*:ok,de:ok";
    return { src: el.querySelector("source").getAttribute("src"), ready: el.readyState, dur: Math.round(el.duration), w: el.videoWidth, played, captions, tracks };
  }, sel);
}

// ---------------- no page is wider than the screen ----------------
// Every page at phone, tablet and desktop width, both languages, light and dark, with every <details> open. The body
// hides what sticks out, so a too wide page is cut off, not scrollable: look for the elements themselves too.
// `node pages.mjs --widths` runs only this part (seconds).
const WIDTHS = [320, 360, 390, 768, 1440];
const tooWide = () => {
  const name = (e) => `${e.tagName.toLowerCase()}${e.className && e.className.baseVal === undefined ? "." + e.className : ""} "${e.textContent.trim().slice(0, 40)}"`;
  const boxed = (e) => { for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) if (getComputedStyle(a).overflowX !== "visible") return true; return false; };
  document.querySelectorAll("details").forEach((d) => { d.open = true; });
  const out = [...document.querySelectorAll("body *")].filter((e) => { const r = e.getBoundingClientRect(); const text = getComputedStyle(e).overflowX === "visible" ? r.left + e.scrollWidth : 0; return r.width && Math.max(r.right, text) > innerWidth + 1 && !boxed(e); }).map(name);
  // a status badge must stay inside its card
  const badges = [...document.querySelectorAll(".tally-legend .badge")].filter((e) => e.getBoundingClientRect().right > e.closest("a").getBoundingClientRect().right).map(name);
  return { page: document.documentElement.scrollWidth, out: [...out, ...badges].slice(-3) };
};
await Promise.all(WIDTHS.map(async (w) => {
  for (const scheme of ["light", "dark"]) {
    const ctx = await b.newContext({ viewport: { width: w, height: 844 }, locale: "en-GB", colorScheme: scheme });
    const page = await ctx.newPage();
    for (const p of PAGES) {
      await page.goto(URL + p, { waitUntil: "load" });
      for (const lang of ["en", "de"]) {
        await page.click(`[data-lang="${lang}"]`); await sleep(100);
        const r = await page.evaluate(tooWide);
        ok(`${w}px/${scheme}/${lang} /${p}: the page is not wider than the screen`, r.page <= w && r.out.length === 0, JSON.stringify(r));
      }
    }
    // the area table on /claims is wider than a phone: it scrolls inside its box, by keyboard too
    await page.goto(URL + "claims/", { waitUntil: "load" });
    const box = page.locator(".area-tally-wrap");
    if (await box.evaluate((n) => n.scrollWidth > n.clientWidth)) {
      await page.locator("#areas a").last().focus(); await page.keyboard.press("Tab");
      const focused = await box.evaluate((n) => document.activeElement === n);
      for (let i = 0; i < 40; i++) await page.keyboard.press("ArrowRight");
      await sleep(400);
      ok(`${w}px/${scheme} /claims: Tab reaches the area table, the arrow keys scroll it to its end`, focused && await box.evaluate((n) => n.scrollLeft + n.clientWidth >= n.scrollWidth - 1));
    } else ok(`${w}px/${scheme} /claims: the area table fits (only wide screens)`, w >= 768);
    await ctx.close();
  }
}));
if (process.argv.includes("--widths")) await finish();

for (const [name, w, h] of [["desktop", 1440, 900], ["mobile", 390, 844]]) {
  for (const scheme of ["light", "dark"]) {
    const ctx = await b.newContext({ viewport: { width: w, height: h }, locale: "en-GB", colorScheme: scheme });
    const page = await ctx.newPage();
    const errs = [], external = [];
    page.on("pageerror", (e) => errs.push(String(e).slice(0, 140)));
    page.on("console", (m) => { if (m.type() === "error") errs.push(m.text().slice(0, 140)); });
    page.on("request", (r) => { const u = r.url(); if (!u.startsWith(URL.replace(/\/$/, "")) && !u.startsWith("data:")) external.push(u.slice(0, 80)); });
    const tag = `${name}/${scheme}`;
    const shot = (n) => shotDir ? page.screenshot({ path: `${shotDir}/pages-${name}-${scheme}-${n}.png` }) : null;
    const FG = async () => page.evaluate(() => window.FG.counts);

    // ---------------- every page, both languages ----------------
    for (const p of PAGES) {
      const label = `${tag} /${p}`;
      await page.goto(URL + p, { waitUntil: "load" }); await sleep(400);
      await page.evaluate(() => { localStorage.setItem("fg.site.lang", "en"); }); await page.reload({ waitUntil: "load" }); await sleep(300);
      ok(`${label}: theme follows the system (${scheme})`, (await page.getAttribute("html", "data-theme")) === scheme);
      ok(`${label}: English h1, page marked in the nav`, (await page.textContent("h1")).trim().length > 4 && (p === "" || (await page.$$('.nav a[aria-current="page"]')).length === 1));
      ok(`${label}: Star button links to the repository`, (await page.getAttribute("#starBtn", "href")) === "https://github.com/supermhel/fengarde");
      ok(`${label}: no horizontal overflow`, await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
      if (name === "mobile") ok(`${label}: phone nav fades its right edge while links are off-screen, not once scrolled to the end`, await page.evaluate(async () => {
        const n = document.querySelector(".top .nav"); const before = n.classList.contains("more");
        n.scrollLeft = n.scrollWidth; await new Promise((r) => setTimeout(r, 120)); const after = n.classList.contains("more"); n.scrollLeft = 0;
        return before && !after; }));
      ok(`${label}: the top bar fits (language toggle not clipped)`, await page.evaluate(() => document.querySelector(".top .seg").getBoundingClientRect().right <= window.innerWidth - 8));
      ok(`${label}: no wording beyond the register (EN)`, !OVERCLAIM.test(await page.textContent("body")), ((await page.textContent("body")).match(OVERCLAIM) || [""])[0]);
      ok(`${label}: no train-status words (EN)`, !TRAIN.test(await page.textContent("body")), ((await page.textContent("body")).match(TRAIN) || [""])[0]);
      await page.click('[data-lang="de"]'); await sleep(200);
      const de = await page.evaluate(() => {
        const keys = Object.keys(window.FG.strings.en);
        const bad = [...document.querySelectorAll("[data-i18n],[data-i18n-html]")].filter((el) => !el.textContent.trim() || keys.includes(el.textContent.trim())).map((el) => el.getAttribute("data-i18n") || el.getAttribute("data-i18n-html"));
        return { lang: document.documentElement.lang, h1: document.querySelector("h1").textContent, bad, title: document.title };
      });
      ok(`${label}: German from the same source (lang=de, every string filled)`, de.lang === "de" && de.h1.includes(H1_DE[p]) && de.bad.length === 0 && de.title.includes("FENGARDE"), JSON.stringify(de));
      ok(`${label}: no train-status words (DE)`, !TRAIN.test(await page.textContent("body")));
      ok(`${label}: no wording beyond the register (DE)`, !OVERCLAIM.test(await page.textContent("body")), ((await page.textContent("body")).match(OVERCLAIM) || [""])[0]);
      if (p === "") await shot("home-de");
      await page.click('[data-lang="en"]'); await sleep(150);
      await page.click("#themeBtn"); const flipped = await page.getAttribute("html", "data-theme"); await page.click("#themeBtn");
      ok(`${label}: theme switch flips light and dark`, flipped !== scheme && (await page.getAttribute("html", "data-theme")) === scheme);
    }

    // ---------------- generated counts ----------------
    await page.goto(URL + "rules/", { waitUntil: "load" }); await sleep(300);
    let c = await FG();
    ok(`${tag}: /rules lists every rule (${c.rules}) and every parser (${c.parsers}) from the repo`, (await page.$$(".rl")).length === c.rules && (await page.$$(".plist li")).length === c.parsers && (await page.textContent("h1")).startsWith(`${c.rules} rules`));
    ok(`${tag}: /rules: OT and AI-agent groups present, each rule links its file`, (await page.$$("#ot .rl")).length === c.ot_rules && (await page.$$("#ai .rl")).length === c.ai_rules && (await page.$$('.rl a[href*="/contracts/rules/"]')).length === c.rules);
    await page.goto(URL, { waitUntil: "load" }); await sleep(300);
    const stats = await page.textContent("#stats");
    ok(`${tag}: landing stats carry the generated counts`, stats.includes(`${c.rules} detection rules`) && stats.includes(`${c.parsers} parsers`) && stats.includes(`${c.views} console views`) && stats.includes(`${c.pass} of ${c.claims} claims PASS`), stats);

    // ---------------- /claims ----------------
    await page.goto(URL + "claims/", { waitUntil: "load" }); await sleep(300);
    const rows = await page.$$eval(".crow", (a) => a.map((r) => r.querySelector(".badge").textContent));
    ok(`${tag}: /claims renders all ${c.claims} register rows, each with a register status`, rows.length === c.claims && rows.every((s) => STATUSES.includes(s)));
    await page.click('#claimFilter button[data-status="fail"]'); await sleep(150);
    const vis = await page.$$eval(".crow", (a) => a.filter((r) => !r.hidden).map((r) => r.dataset.status));
    ok(`${tag}: /claims filter shows only FAIL rows (${c.fail})`, vis.length === c.fail && vis.every((s) => s === "fail"));
    await page.goto(URL + "claims/#cap-evidence-package", { waitUntil: "load" }); await sleep(300);
    ok(`${tag}: a chip link opens its row (all rows visible, row on screen)`, await page.evaluate(() => { const r = document.getElementById("cap-evidence-package"); const b = r.getBoundingClientRect(); return !r.hidden && b.top >= 0 && b.top < innerHeight; }));

    // ---------------- /reproduce: unmerged work is marked, not linked ----------------
    await page.goto(URL + "reproduce/", { waitUntil: "load" }); await sleep(200);
    const rp = await page.evaluate(() => {
      const coming = [...document.querySelectorAll("#coming li")].map((li) => li.getAttribute("data-coming"));
      const hrefs = [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href"));
      return { coming, linked: coming.filter((p) => p && hrefs.some((h) => h.includes("/main/" + p))), reproduce: hrefs.some((h) => h.endsWith("/main/docs/guides/reproduce.md")) && hrefs.some((h) => h.endsWith("/main/docs/guides/testing.md")), verify: !!document.querySelector("#verify a.claim .badge") };
    });
    ok(`${tag}: /reproduce: any coming item names its path and is not linked; merged docs/guides/reproduce.md, docs/guides/testing.md and the verifier step are`, rp.coming.every(Boolean) && rp.linked.length === 0 && rp.reproduce && rp.verify, JSON.stringify(rp));

    // ---------------- lanes: matching chapter + claim chips ----------------
    for (const [p, vid] of [["evaluators/", "fengarde-console-tour"], ["mittelstand/", "fengarde-chapter-triage"], ["mssp/", "fengarde-chapter-access"]]) {
      await page.goto(URL + p, { waitUntil: "load" }); await sleep(200);
      const v = await playVideo(page, "video");
      ok(`${tag}: /${p} plays its chapter (${vid}) with EN/DE captions and shows register chips`, v.src.includes(vid) && v.ready >= 2 && v.played === true && v.captions && (await page.$$("a.claim .badge")).length >= 3, JSON.stringify(v));
    }
    await page.goto(URL + "evaluators/", { waitUntil: "load" });
    ok(`${tag}: evaluator lane leads with the one-minute path and the venv note`, /pip install -e \.[\s\S]*fengarde-demo/.test(await page.textContent("pre.cmd")) && /PEP 668/.test(await page.textContent("#one-minute")));

    // ---------------- landing: board, both replays, embedded console ----------------
    await page.goto(URL, { waitUntil: "load" }); await sleep(800);
    ok(`${tag}: idle board lists the five stages as waiting, none passed`, (await page.$$("#boardBody tr")).length === 5 && (await page.$$("#boardBody .st.idle")).length === 5 && (await page.$$("#boardBody .st.pass")).length === 0);
    ok(`${tag}: board stage rows carry the generated counts`, (await text(page, "#boardBody")).toLowerCase().includes(`${c.rules} rules`) && (await text(page, "#boardBody")).toLowerCase().includes(`${c.parsers} parsers`));
    if (name === "desktop") ok(`${tag}: the first viewport shows the headline, both replay buttons and the board head`, await page.evaluate(() => ["#replay", "#replayAi", ".board-head"].every((s) => document.querySelector(s).getBoundingClientRect().bottom <= innerHeight)));
    await shot("home");
    await page.evaluate(() => { window.__msgs = []; window.addEventListener("message", (e) => { if (e.data && e.data.source === "fengarde-demo") window.__msgs.push(e.data); }); });
    await page.click("#replay");
    await page.waitForSelector("#boardBody tr.alarm-row", { timeout: 25000 });
    ok(`${tag}: replay raises amber alarm rows on the board`, (await page.$$("#boardBody tr.alarm-row .st.alarm")).length >= 1);
    ok(`${tag}: stages read passed only once the replay has gone through them`, (await page.$$("#boardBody .st.pass")).length >= 1);
    await page.waitForFunction(() => /incident/i.test(document.querySelector("#boardBody")?.textContent || ""), null, { timeout: 25000 });
    ok(`${tag}: the incident is announced`, true);
    await page.waitForFunction(() => /finished/i.test(document.querySelector("#boardState")?.textContent || ""), null, { timeout: 25000 });
    ok(`${tag}: state reads finished and the button offers replay again`, (await page.textContent("#replay .lbl")).toLowerCase().includes("again"));
    const f = page.frameLocator("#frame");
    await f.locator('.nav a[href="#/incidents"]').click();
    await f.locator("table.data tbody tr.clk").first().click();
    await f.locator("button.btn", { hasText: /build|erstellen/i }).first().click();
    await page.waitForSelector("#boardBody .st.checked", { timeout: 15000 }).catch(() => {});
    ok(`${tag}: building the evidence package in the console flips the incident row to "chain checked"`, !!(await page.$("#boardBody .st.checked")) && /chain checked/i.test(await text(page, "#boardBody")),
      JSON.stringify(await page.evaluate(() => window.__msgs.map((m) => [m.type, m.id || m.incident || ""]))) + " " + (await page.textContent("#boardBody")).slice(0, 160));
    ok(`${tag}: the embedded console follows the page theme (${scheme})`, await page.frameLocator("#frame").locator("html").getAttribute("data-theme") === scheme);
    await page.locator("#console").scrollIntoViewIfNeeded(); await sleep(400);
    await shot("replayed");
    await page.click('[data-lang="de"]'); await sleep(300);
    ok(`${tag}: DE board: title, statuses and replay label`, (await page.textContent(".board-head h2")).includes("Pipeline-Tafel") && /Kette geprüft|Alarm|durchlaufen/.test(await text(page, "#boardBody")) && (await page.textContent("#replay .lbl")).includes("Erneut"));
    await page.click('[data-lang="en"]');

    await page.evaluate(() => { window.__msgs = []; });
    await page.click("#replayAi");
    await page.waitForFunction(() => /finished/i.test(document.querySelector("#boardState")?.textContent || "") && window.__msgs.some((m) => m.type === "replay-done"), null, { timeout: 90000 });
    const msgs = await page.evaluate(() => window.__msgs);
    const rules = msgs.filter((m) => m.type === "alarm").map((m) => m.rule), incs = msgs.filter((m) => m.type === "incident");
    ok(`${tag}: AI-to-OT replay raises 7 alarms with the chain's titles`, rules.length === 7 && ["n8n new webhook exposed", "outside business hours", "prompt-injection indicator", "non-allowlisted domain", "credential material", "Modbus/TCP write"].every((x) => rules.some((r) => r.includes(x))), rules.join(" | "));
    ok(`${tag}: AI-to-OT replay announces two incidents (7 and 5 alarms)`, incs.length === 2 && incs.map((i) => i.alerts).sort().join() === "5,7", JSON.stringify(incs.map((i) => [i.entity, i.alerts])));
    ok(`${tag}: board and terminal say synthetic input, not recorded`, /synthetic/i.test(await page.textContent("#boardTag")) && /synthetic/i.test(await page.textContent("#termSub")) && !/recorded/i.test(await page.textContent("#termSub")));
    ok(`${tag}: WS-1 stays waiting (no collector ran in the AI-to-OT scenario)`, await page.evaluate(() => [...document.querySelectorAll("#boardBody tr")].some((r) => r.textContent.includes("WS-1") && r.querySelector(".st.idle"))));
    await shot("ai-ot");
    const sel = page.frameLocator("#frame").locator(".demo-bar select");
    const idle = async () => (await page.textContent("#replay .lbl")).includes("Replay the attack") && (await page.textContent("#replayAi .lbl")) === "Replay the AI-to-OT chain" && !(await page.$("#replay:disabled, #replayAi:disabled")) && /lab/i.test(await page.textContent("#termSub"));
    await sel.selectOption("lab"); await sleep(700);
    ok(`${tag}: switching scenario after a finished replay returns the page to idle`, await idle());
    await page.click("#replayAi"); await sleep(2500);
    await sel.selectOption("lab"); await sleep(700);
    ok(`${tag}: switching scenario mid-replay re-enables both buttons and clears the board`, await idle() && !(await page.$("#boardBody .fresh")));

    // ---------------- /demo: chapters next to claims, tiles, architecture lit by a replay ----------------
    await page.goto(URL + "demo/", { waitUntil: "load" }); await sleep(300);
    const chapters = await page.$$(".vrow");
    ok(`${tag}: /demo has four chapters, each next to a claim chip`, chapters.length === 4 && (await page.$$eval(".vrow", (a) => a.every((r) => r.querySelector("video") && r.querySelector("a.claim .badge")))));
    for (let i = 0; i < 4; i++) {
      const v = await playVideo(page, `.vrow:nth-of-type(${i + 1}) video`);
      ok(`${tag}: chapter ${i + 1} (${v.src.split("/").pop()}) loads, plays and has EN/DE captions`, v.ready >= 2 && v.dur >= 40 && v.w === 1280 && v.played === true && v.captions, JSON.stringify(v));
    }
    const shown = () => page.$$eval("video", (vs) => vs.map((v) => [...v.textTracks].filter((t) => t.mode === "showing").map((t) => t.language).join()).join("|"));
    await page.click('[data-lang="de"]'); await sleep(200);
    const shownDe = await shown();
    await page.click('[data-lang="en"]'); await sleep(200);
    const shownEn = await shown();
    ok(`${tag}: the captions follow the page language (DE page shows the German track, EN the English)`, shownDe === "de|de|de|de" && shownEn === "en|en|en|en", `${shownDe} / ${shownEn}`);
    await page.evaluate(async () => { for (const img of document.querySelectorAll("#viewGrid img")) { img.loading = "eager"; } await new Promise((r) => setTimeout(r, 1500)); });
    ok(`${tag}: twelve view tiles, the console ones open docs/console, every screenshot loads`, (await page.$$("#viewGrid a.view")).length === 12 && (await page.$$eval("#viewGrid a.view", (a) => a.filter((x) => x.getAttribute("href").startsWith("../console/")).length)) >= 11 && (await page.$$eval("#viewGrid img", (a) => a.every((i) => i.complete && i.naturalWidth > 0))));
    ok(`${tag}: nine architecture boxes, each linking to its directory`, (await page.$$eval("#archSvg a.an", (a) => a.filter((x) => /tree\/main\/services\/ws\d-/.test(x.getAttribute("href"))).length)) === 9);
    await page.click("#replay");
    ok(`${tag}: the architecture boxes light as the replay passes`, await page.waitForSelector("#archSvg .an.lit", { timeout: 25000 }).then(() => true).catch(() => false));
    await page.locator("#archWrap").scrollIntoViewIfNeeded(); await sleep(300);
    await shot("demo-arch");

    // ---------------- old console links keep working ----------------
    await page.goto(URL + "demo/#/alarms", { waitUntil: "load" }); await sleep(800);
    ok(`${tag}: old deep link demo/#/alarms forwards to console/#/alarms`, page.url().endsWith("/console/#/alarms"));
    await page.goto(URL + "demo/?scenario=ai-ot", { waitUntil: "load" }); await sleep(800);
    ok(`${tag}: old link demo/?scenario=ai-ot forwards to the console`, /\/console\/\?scenario=ai-ot$/.test(page.url()));

    ok(`${tag}: makes no third-party requests`, external.length === 0, [...new Set(external)].join(" | "));
    ok(`${tag}: no uncaught errors`, errs.length === 0, errs.join(" | "));
    await ctx.close();
  }
}
await finish();

async function finish() {
  await b.close();
  const bad = res.filter((r) => !r).length;
  console.log(`${res.length - bad}/${res.length} passed`);
  process.exit(bad ? 1 : 0);
}
