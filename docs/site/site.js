/* FENGARDE project site: language and theme switch, the pipeline board and its replays, the
   architecture diagram, and the claim filter. Data and both languages come from data.js, which
   tools/build_site.py generates; every page is readable without this script (English, prerendered). */
(function () {
  "use strict";
  var FG = window.FG || { counts: {}, vars: {}, strings: { en: {}, de: {} } };
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var ORIGIN = location.origin === "null" ? "*" : location.origin;
  var esc = function (s) { return String(s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); };
  var fill = function (s, o) { return String(s).replace(/\{(\w+)\}/g, function (m, k) { return o && o[k] != null ? o[k] : (FG.counts[k] != null ? FG.counts[k] : (FG.vars[k] != null ? FG.vars[k] : m)); }); };

  var lang = (function () {
    try { var s = localStorage.getItem("fg.site.lang"); if (s === "de" || s === "en") return s; } catch (e) { /* storage blocked */ }
    return (navigator.language || "en").toLowerCase().indexOf("de") === 0 ? "de" : "en";
  })();
  var t = function (k, o) { var v = FG.strings[lang][k]; if (v == null) v = FG.strings.en[k]; return v == null ? k : fill(v, o); };

  /* ---------------- language ---------------- */
  var renderers = [];
  function applyLang() {
    document.documentElement.lang = lang;
    $$("[data-i18n]").forEach(function (el) { el.textContent = t(el.getAttribute("data-i18n")); });
    $$("[data-i18n-html]").forEach(function (el) { el.innerHTML = t(el.getAttribute("data-i18n-html")); });
    $$("[data-i18n-attr]").forEach(function (el) {
      el.getAttribute("data-i18n-attr").split(",").forEach(function (p) { var i = p.indexOf(":"); el.setAttribute(p.slice(0, i), t(p.slice(i + 1))); });
    });
    $$("[data-lang]").forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-lang") === lang)); });
    // recordings: show the caption track in the page language (English is the HTML default)
    $$("video").forEach(function (v) {
      var tt = v.textTracks, i, has = false;
      for (i = 0; i < tt.length; i++) if (tt[i].language === lang) has = true;
      if (has) for (i = 0; i < tt.length; i++) tt[i].mode = tt[i].language === lang ? "showing" : "disabled";
    });
    renderers.forEach(function (f) { f(); });
    try { localStorage.setItem("fg.site.lang", lang); localStorage.setItem("fg.lang", lang); } catch (e) { /* storage blocked */ }
  }
  $$("[data-lang]").forEach(function (b) { b.addEventListener("click", function () { lang = b.getAttribute("data-lang"); applyLang(); }); });

  /* ---------------- theme ---------------- */
  var themeBtn = $("#themeBtn");
  if (themeBtn) themeBtn.addEventListener("click", function () {
    var next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("fg.site.theme", next); } catch (e) { /* storage blocked */ }
    syncConsoleTheme(next);
  });
  /* The embedded console (same origin) keeps its theme in fg.theme: follow the site so a dark page does not
     frame a light console. Seeded before the frame loads; a later switch also updates the open frame. */
  function syncConsoleTheme(t) {
    try { localStorage.setItem("fg.theme", t); } catch (e) { /* storage blocked */ }
    var f = document.getElementById("frame");
    try { if (f && f.contentDocument && f.contentDocument.documentElement) f.contentDocument.documentElement.dataset.theme = t; } catch (e) { /* not loaded */ }
  }

  /* ---------------- phone nav: fade the right edge while more links sit off-screen ---------------- */
  var navRow = $(".top .nav");
  if (navRow) {
    var navMore = function () { navRow.classList.toggle("more", navRow.scrollWidth - navRow.clientWidth - navRow.scrollLeft > 4); };
    navRow.addEventListener("scroll", navMore, { passive: true }); window.addEventListener("resize", navMore); navMore();
  }

  /* ---------------- videos: one plays at a time ---------------- */
  $$("video").forEach(function (v) { v.addEventListener("play", function () { $$("video").forEach(function (o) { if (o !== v) o.pause(); }); }); });

  /* ---------------- claim filter (/claims) ---------------- */
  var filter = $("#claimFilter");
  if (filter) {
    var rows = $$(".crow");
    var setFilter = function (st) {
      $$("button", filter).forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-status") === st)); });
      rows.forEach(function (r) { r.hidden = st !== "all" && r.getAttribute("data-status") !== st; });
    };
    $$("button", filter).forEach(function (b) {
      var st = b.getAttribute("data-status");
      var n = st === "all" ? rows.length : rows.filter(function (r) { return r.getAttribute("data-status") === st; }).length;
      b.insertAdjacentHTML("beforeend", '<span class="n">' + n + "</span>");
      b.addEventListener("click", function () { setFilter(st); history.replaceState(null, "", st === "all" ? location.pathname : "#status=" + st); });
    });
    var fromHash = function () {
      var m = /status=([\w-]+)/.exec(location.hash);
      setFilter(m ? m[1] : "all");
      // a chip links to #<claim-id>: the row may have been hidden by a filter when the browser tried to scroll to it
      var target = !m && location.hash.length > 1 && document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (target) target.scrollIntoView({ block: "start", behavior: "instant" });
    };
    window.addEventListener("hashchange", fromHash);
    fromHash();
  }

  /* ---------------- architecture diagram ---------------- */
  var GH = "https://github.com/supermhel/fengarde/tree/main/services/";
  // [id, label, directory, row, column, reads[], writes[]]
  var ARCH = [
    ["ws1", "WS-1", "ws1-collectors", 0, 0, [], ["raw.events", "assets.updates"]],
    ["ws2", "WS-2", "ws2-normalization", 0, 1, ["raw.events"], ["normalized.events"]],
    ["ws4", "WS-4", "ws4-detection", 0, 2, ["normalized.events"], ["scored.events", "alerts", "ai.requests"]],
    ["ws8", "WS-8", "ws8-correlation", 0, 3, ["alerts"], ["incidents", "incident.graph"]],
    ["ws9", "WS-9", "ws9-resolver", 0, 4, ["alerts"], ["entity.updates"]],
    ["ws3", "WS-3", "ws3-indexer", 0, 5, ["normalized.events", "scored.events", "alerts", "incidents", "incident.graph", "entity.updates", "ai.results"], []],
    ["ws6", "WS-6", "ws6-inventory", 1, 0, ["assets.updates"], ["raw.events"]],
    ["ws5", "WS-5", "ws5-ai", 1, 2, ["ai.requests"], ["ai.results", "alerts"]],
    ["ws7", "WS-7", "ws7-dashboard", 1, 5, [], []],
  ];
  var arch = $("#archSvg");
  function renderArch() {
    var W = 170, H = 80, step = 186, busY = 270, out = "";
    out += '<title id="archT">' + esc(t("arch_title")) + '</title><desc id="archD">' + esc(t("arch_desc")) + "</desc>";
    out += '<line class="bus" id="busLine" x1="6" y1="' + busY + '" x2="1114" y2="' + busY + '"/>';
    out += '<text class="bus-lb" x="330" y="' + (busY + 24) + '">' + esc(t("arch_bus")) + "</text>";
    out += '<line class="http" x1="1104" y1="' + (busY + 50) + '" x2="1104" y2="' + (20 + H) + '"/><text class="bus-lb" x="1096" y="' + (busY + 66) + '" text-anchor="end">' + esc(t("arch_http")) + "</text>";
    ARCH.forEach(function (n) {
      var x = 6 + n[4] * step, top = n[3] === 0, y = top ? 20 : busY + 44, id = n[0];
      var lines = [];
      if (n[5].length) { lines.push(["lb", t("arch_reads")]); n[5].forEach(function (q) { lines.push(["tp", q]); }); }
      if (n[6].length) { lines.push(["lb", t("arch_writes")]); n[6].forEach(function (q) { lines.push(["tp", q]); }); }
      if (id === "ws7") lines = [["lb", t("arch_http")], ["tp", "WS-3 triage API"], ["tp", "WS-6 inventory (GET)"], ["tp", "Prometheus (opt-in)"]];
      var ty = y + H + 20;
      var txt = lines.map(function (l, i) { return '<text class="' + l[0] + '" x="' + (x + 2) + '" y="' + (ty + i * 14 + (l[0] === "lb" ? 2 : 0)) + '">' + esc(l[1]) + "</text>"; }).join("");
      var sx = x + W - (id === "ws3" ? 34 : 12);
      var stub = id === "ws7" ? "" : top
        ? '<line class="stub" data-n="' + id + '" x1="' + sx + '" y1="' + (y + H) + '" x2="' + sx + '" y2="' + busY + '"/>'
        : '<line class="stub" data-n="' + id + '" x1="' + sx + '" y1="' + busY + '" x2="' + sx + '" y2="' + y + '"/>';
      var sub = t("as_" + id);
      out += stub + '<a class="an' + (id === "ws4" || id === "ws8" ? " alarm" : "") + '" id="n-' + id + '" href="' + GH + n[2] + '" aria-label="' + n[1] + " " + esc(sub) + '"><rect x="' + x + '" y="' + y + '" width="' + W + '" height="' + H + '" rx="8"/>' +
        '<text class="nm" x="' + (x + 14) + '" y="' + (y + 32) + '">' + n[1] + '</text><text class="sb" x="' + (x + 14) + '" y="' + (y + 54) + '">' + esc(sub) + "</text>" + txt + "</a>";
    });
    arch.innerHTML = out;
  }
  if (arch) renderers.push(renderArch);

  /* ---------------- the pipeline board + replays ---------------- */
  var boardBody = $("#boardBody"), frame = $("#frame");
  var stageOn = {}, dyn = [], replayState = "idle", scenario = "lab", MAX_DYN = 3;
  var STAGES = ["ws1", "ws2", "ws4", "ws8", "ws3"];
  function flapHtml(text, base) {
    var out = "", i = 0;
    String(text).split("").forEach(function (c) { out += '<span class="ch" style="--d:' + (base + i * 22) + 'ms">' + (c === " " ? "&nbsp;" : esc(c)) + "</span>"; i++; });
    return out;
  }
  function stHtml(kind, fresh, base) {
    var label = t("st_" + kind);
    return '<span class="st ' + kind + (fresh ? " fresh" : "") + '"><span>' + (fresh ? flapHtml(label, base) : esc(label)) + "</span></span>";
  }
  function cell(cls, h, fresh) { return '<td class="' + cls + (fresh ? " fresh" : "") + '">' + h + "</td>"; }
  function rowHtml(r) {
    var f = r.fresh;
    var time = r.at ? new Date(r.at).toLocaleTimeString(lang === "de" ? "de-DE" : "en-GB", { hour: "2-digit", minute: "2-digit" }) : "—";
    var ev = r.kind === "incident" ? t("ev_incident", { n: r.tactics.length, a: r.alerts }) : r.ev;
    var src = r.kind === "incident" ? t("src_incident") : r.src;
    var h = '<tr class="' + (r.kind === "alarm" ? "alarm-row" : r.kind) + '">' +
      cell("c-time m", f ? flapHtml(time, 0) : esc(time), f) + cell("c-src m", f ? flapHtml(src, 60) : esc(src), f) +
      cell("c-ev", f ? flapHtml(ev, 120) : esc(ev), f) + cell("c-topic m", f ? flapHtml(r.topic, 200) : esc(r.topic), f) +
      '<td class="c-st">' + stHtml(r.st, f, 260) + "</td></tr>";
    r.fresh = false;
    return h;
  }
  var TOPICS = { ws1: "raw.events", ws2: "normalized.events", ws4: "alerts", ws8: "incidents", ws3: "alerts, incidents" };
  function renderBoard() {
    if (!boardBody) return;
    var base = STAGES.map(function (id) { return { kind: "stage", at: 0, src: "WS-" + id.slice(2), ev: t("stg_" + id), topic: TOPICS[id], st: stageOn[id] ? "pass" : "idle" }; });
    boardBody.innerHTML = dyn.concat(base).map(rowHtml).join("");
  }
  function setReplayUi() {
    var busy = replayState === "running" || replayState === "starting";
    [["lab", "#replay", "replay"], ["ai-ot", "#replayAi", "replay_ai"]].forEach(function (b) {
      var btn = $(b[1]); if (!btn) return;
      var label = $(".lbl", btn);
      label.textContent = scenario === b[0] ? (busy ? t("replaying") : replayState === "done" ? t("again") : t(b[2])) : t(b[2]);
      btn.disabled = busy;
    });
    var tag = $("#boardTag"); if (tag) tag.textContent = t(scenario === "ai-ot" ? "b_tag_ai" : "b_tag_lab");
    var sub = $("#termSub"); if (sub) sub.textContent = t(scenario === "ai-ot" ? "term_sub_ai" : "term_sub_lab");
    var st = $("#boardState"); if (st) st.textContent = busy ? t("b_run") : replayState === "done" ? t("b_done") : t("b_idle");
  }
  function announce(msg) { var l = $("#live"); if (l) l.textContent = msg; }
  var litTimers = {};
  function light(ids, ms) {
    ids.forEach(function (id) { if (STAGES.indexOf(id) >= 0 && !stageOn[id]) { stageOn[id] = true; renderBoard(); } });
    if (!arch) return;
    ids.forEach(function (id) {
      var el = $("#n-" + id), st = document.querySelector('.stub[data-n="' + id + '"]');
      if (!el) return;
      el.classList.add("lit"); if (st) st.classList.add("on"); $("#busLine").classList.add("live");
      clearTimeout(litTimers[id]);
      litTimers[id] = setTimeout(function () { el.classList.remove("lit"); if (st) st.classList.remove("on"); }, ms || 1700);
    });
    clearTimeout(litTimers.bus); litTimers.bus = setTimeout(function () { var b = $("#busLine"); if (b) b.classList.remove("live"); }, (ms || 1700) + 300);
  }
  if (boardBody || $("#replay")) renderers.push(function () { setReplayUi(); renderBoard(); });

  if (frame) {
    var frameLoaded = false, frameWaiters = [];
    var loadFrame = function () {
      if (frame.getAttribute("src")) return;
      syncConsoleTheme(document.documentElement.getAttribute("data-theme") || "light");
      frame.addEventListener("load", function () { frameLoaded = true; frameWaiters.splice(0).forEach(function (f) { f(); }); });
      frame.setAttribute("src", frame.getAttribute("data-src"));
    };
    var whenFrame = function (fn) { if (frameLoaded) fn(); else { frameWaiters.push(fn); loadFrame(); } };
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (es) { if (es.some(function (e) { return e.isIntersecting; })) loadFrame(); }, { rootMargin: "700px 0px" }).observe(frame);
    } else loadFrame();

    var retry = null;
    var startReplay = function (scn) {
      if (replayState === "running" || replayState === "starting") return;
      scenario = scn === "ai-ot" ? "ai-ot" : "lab";
      replayState = "starting"; setReplayUi();
      whenFrame(function () {
        var tries = 0;
        clearInterval(retry);
        retry = setInterval(function () {           // the demo registers its listener after its first API call: retry until it acks
          if (replayState !== "starting" || ++tries > 40) { clearInterval(retry); if (replayState === "starting") { replayState = "idle"; setReplayUi(); } return; }
          frame.contentWindow.postMessage({ source: "fengarde-page", type: "replay", scenario: scenario }, ORIGIN);
        }, 300);
      });
      var target = $(boardBody ? "#console" : "#archWrap") || frame;
      target.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    };
    var rb = $("#replay"), ra = $("#replayAi");
    if (rb) rb.addEventListener("click", function () { startReplay("lab"); });
    if (ra) ra.addEventListener("click", function () { startReplay("ai-ot"); });
    document.addEventListener("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT|BUTTON)$/.test((e.target || {}).tagName || "")) return;
      if ((e.key === "r" || e.key === "R") && rb) startReplay("lab");
      if ((e.key === "a" || e.key === "A") && ra) startReplay("ai-ot");
    });

    window.addEventListener("message", function (e) {
      var d = e.data;
      if (e.origin !== location.origin && location.origin !== "null") return;
      if (!d || d.source !== "fengarde-demo") return;
      if (d.type === "replay-start") {
        clearInterval(retry); replayState = "running"; if (d.scenario) scenario = d.scenario; dyn = []; stageOn = {}; setReplayUi(); renderBoard(); announce("");
        if (scenario === "lab") light(["ws1"], 1500);           // ai-ot injects raw records: no collector runs
        setTimeout(function () { light(["ws2"], 1500); }, 350); setTimeout(function () { light(["ws4"], 1500); }, 900);
      } else if (d.type === "alarm") {
        dyn.unshift({ kind: "alarm", at: d.at, src: d.ip || "—", ev: d.rule, topic: d.tactic || "—", st: "alarm", fresh: true });
        dyn = dyn.slice(0, MAX_DYN); renderBoard(); announce(t("live_alarm", { r: d.rule, ip: d.ip })); light(["ws4", "ws3"], 1900);
      } else if (d.type === "incident") {
        dyn.unshift({ kind: "incident", at: d.at, tactics: d.tactics || [], alerts: d.alerts, topic: (d.tactics || []).join(" · "), st: "alarm", id: d.id, fresh: true });
        dyn = dyn.slice(0, MAX_DYN); renderBoard(); announce(t("live_incident", { e: d.entity })); light(["ws8", "ws9", "ws3"], 2200);
      } else if (d.type === "verified") {
        dyn.forEach(function (r) { if (r.kind === "incident" && r.id === d.incident && r.st !== "checked") { r.st = "checked"; r.fresh = true; } });
        renderBoard(); announce(t("live_checked", { b: d.blocks })); light(["ws3"], 2200);
      } else if (d.type === "replay-done") { replayState = "done"; setReplayUi(); }
      else if (d.type === "scenario") { scenario = d.id; if (replayState === "done") replayState = "idle"; setReplayUi(); }
      else if (d.type === "reset") { replayState = "idle"; dyn = []; stageOn = {}; setReplayUi(); renderBoard(); }
    });
  }

  applyLang();
})();
