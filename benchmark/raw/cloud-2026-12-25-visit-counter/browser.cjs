// A visitor's browser on a page that carries the counter script, then the owner's browser: sign-in page, dashboard, the
// snippet GoatCounter hands out. Prints every request, every Set-Cookie and the cookies each browser holds.
// node browser.cjs <visitor page URL> <counter base URL> <host name of the counter> <email> <password file>
const fs = require("fs");
const { chromium } = require("playwright");
const [page0, base, host, email, pwFile] = process.argv.slice(2);
const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const args = [`--host-resolver-rules=MAP ${host} 127.0.0.1`];
async function session(browser, name, run) {
  const ctx = await browser.newContext({ userAgent: UA }); // headless Chromium's own name is counted as a bot
  const page = await ctx.newPage(), seen = {};
  page.on("response", async (r) => {
    const h = await r.headersArray().catch(() => []);
    const c = h.filter((x) => x.name.toLowerCase() === "set-cookie").map((x) => x.value.replace(/=[^;]*/, "=<value>"));
    seen[new URL(r.url()).host] = (seen[new URL(r.url()).host] || 0) + 1;
    if (!c.length && /\.(css|js|woff2|svg|png)(\?|$)/.test(r.url()) && !r.url().includes("/count.js")) return; // static files
    console.log(`${name} ${r.status()} ${r.request().method()} ${r.url().slice(0, 160)} set-cookie=${JSON.stringify(c)}`);
  });
  page.on("requestfailed", (r) => console.log(`${name} FAILED ${r.url().slice(0, 160)} ${r.failure()?.errorText}`));
  await run(page);
  console.log(`${name} cookies held: ${JSON.stringify((await ctx.cookies()).map((c) => [c.name, c.domain]))}`);
  console.log(`${name} answers per host: ${JSON.stringify(seen)}`);
  await ctx.close();
}
(async () => {
  const browser = await chromium.launch({ args });
  await session(browser, "visitor", async (p) => {
    await p.goto(page0); await p.waitForTimeout(3000);
    await p.goto(page0 + "?second"); await p.waitForTimeout(3000);
    console.log("visitor localStorage/sessionStorage entries:", await p.evaluate(() => [localStorage.length, sessionStorage.length]));
  });
  await session(browser, "owner", async (p) => {
    await p.goto(base + "/user/new"); await p.waitForTimeout(1000);
    await p.fill('input[name="email"]', email); await p.fill('input[name="password"]', fs.readFileSync(pwFile, "utf8").trim());
    await Promise.all([p.waitForLoadState("load"), p.press('input[name="password"]', "Enter")]);
    await p.waitForTimeout(4000);
    console.log("owner is on", p.url(), "| title:", await p.title());
    for (const path of ["/", "/code", "/help/start", "/settings/main"]) {
      await p.goto(base + path); await p.waitForTimeout(1500);
      const html = await p.content();
      const urls = [...new Set([...html.matchAll(/(?:src|href)=(?:"|&quot;)((?:https?:)?\/\/[^"&]+)/g)].map((m) => m[1]))];
      console.log(`owner ${path}: script snippet: ${(html.match(/&lt;script data-goatcounter[\s\S]{0,260}?&lt;\/script/) || ["none"])[0].replace(/\s+/g, " ")}`);
      console.log(`owner ${path}: absolute links/sources in the page: ${JSON.stringify(urls)}`);
    }
  });
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
