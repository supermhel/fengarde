"""Project site generator (roadmap P1): the GitHub Pages site under docs/.

    python tools/build_site.py           # validate, then rewrite the generated parts
    python tools/build_site.py --check   # validate, and fail if anything is stale

Sources (edit these, never the generated parts):
  docs/site/strings.json   every visible string, English and German
  docs/claims.yml          the claim register (rows, statuses)
  contracts/rules/*.yml    the rules; the parser registry; the console's views
  eval/SCORECARD.md and eval/adversarial/technique_waivers.yaml
                           the /attack page's statuses (tools/site_attack.py, which also
                           fails the build when they drift from the rule files)
  the page files          docs/index.html and docs/<page>/index.html: layout and
                           which strings, claims and blocks go where

Generated, in place:
  <!-- GEN:head|header|footer|tally|area-tally|rules|parsers|claims|attack-tally|attack|attack-untagged -->
  ... <!-- /GEN:... --> blocks
  the English text of every element carrying data-i18n / data-i18n-html / data-i18n-attr
  the inside of every <a class="claim" data-claim="ID"> chip
  docs/site/data.js        counts + both languages for the language switch

Validation fails (exit 1) when:
  - a key is missing in one language, or a key's {placeholders} differ between them;
  - a page uses a key, a claim id or a placeholder that does not exist;
  - a page, site.css or site.js would load anything from another host;
  - a link into the repository (github.com/supermhel/fengarde/blob|tree/main/...)
    names a path that does not exist (so "coming" things cannot be linked early);
  - (--check) any generated part differs from what is on disk.

Counts are derived, never typed in: tools/check_counts.py's truth() for rules,
stable/experimental, MITRE and parsers; the console's App.tsx for views.
Only dependency: pyyaml.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_counts  # noqa: E402
import claims as claims_mod  # noqa: E402
import site_attack  # noqa: E402

ROOT = HERE.parent
STRINGS = Path("docs/site/strings.json")
DATA_JS = Path("docs/site/data.js")
APP_TSX = Path("services/ws7-dashboard/app/src/App.tsx")
SITE_URL = "https://supermhel.github.io/fengarde/"
REPO = "https://github.com/supermhel/fengarde"
GH = REPO + "/blob/main"
TREE = REPO + "/tree/main"
STATUSES = claims_mod.STATUSES

# key, file, prefix of its title/description strings
PAGES = [
    ("home", "docs/index.html", "l"),
    ("evaluators", "docs/evaluators/index.html", "ev"),
    ("mittelstand", "docs/mittelstand/index.html", "mi"),
    ("mssp", "docs/mssp/index.html", "ms"),
    ("claims", "docs/claims/index.html", "cl"),
    ("reproduce", "docs/reproduce/index.html", "rp"),
    ("demo", "docs/demo/index.html", "dm"),
    ("rules", "docs/rules/index.html", "ru"),
    ("attack", "docs/attack/index.html", "at"),
]
NAV = [("evaluators", "nav_eval"), ("mittelstand", "nav_mit"), ("mssp", "nav_mssp"), None,
       ("claims", "nav_claims"), ("reproduce", "nav_repro"), ("demo", "nav_demo"), ("rules", "nav_rules"),
       ("attack", "nav_attack")]
# /attack: technique status -> (badge class, string key). Statuses come from tools/site_attack.py only.
AT_STATUS = {"fired": ("s-fired", "at_st_fired"), "notex": ("s-notex", "at_st_notex"),
             "waived": ("s-waived", "at_st_waived")}
AT_SECTIONS = {"attack": ("enterprise", "at_fw_enterprise"), "attack-ics": ("ics", "at_fw_ics"),
               "atlas": ("atlas", "at_fw_atlas")}
DOMAINS = [("identity", ("common_", "win_")), ("cloud", ("cloud_", "dc_", "email_", "m365_", "n8n_")),
           ("ot", ("ot_",)), ("ai", ("agent_",)), ("bank", ("bank_",))]
LEVELS = ("critical", "high", "medium", "low", "informational")
STATUS_CLASS = {"PASS": "pass", "FAIL": "fail", "INSUFFICIENT": "insufficient",
                "NOT TESTED": "not-tested", "AHEAD-OF-EVIDENCE": "ahead"}
STATUS_KEY = {"PASS": "status_PASS", "FAIL": "status_FAIL", "INSUFFICIENT": "status_INSUFFICIENT",
              "NOT TESTED": "status_NOT_TESTED", "AHEAD-OF-EVIDENCE": "status_AHEAD"}

LOGO = ('<svg width="26" height="26" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 '
        '4.6-1.7 8-6 8-11V5z" fill="#4f46e5"/><path d="M8.5 12.2 11 14.6l4.6-5" fill="none" stroke="#fff" '
        'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>')
GH_ICON = ('<svg class="gh-ic" width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 '
           '2C6.48 2 2 6.58 2 12.25c0 4.53 2.87 8.37 6.84 9.73.5.1.68-.22.68-.5 0-.24-.01-1.04-.01-1.88-2.78.62-3.37-1.21-3.37-1.21'
           '-.46-1.19-1.11-1.51-1.11-1.51-.91-.63.07-.62.07-.62 1 .07 1.53 1.05 1.53 1.05.89 1.56 2.34 1.11 2.91.85.09-.66.35-1.11.63'
           '-1.37-2.22-.26-4.56-1.14-4.56-5.06 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 '
           '.84-.28 2.75 1.05a9.3 9.3 0 0 1 5 0c1.9'
           '-1.33 2.74-1.05 2.74-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.93-2.34 4.79-4.57 5.05.36.32.68.94.68 1.9 0 '
           '1.37-.01 2.48-.01 2.81 0 .28.18.61.69.5A10.26 10.26 0 0 0 22 12.25C22 6.58 17.52 2 12 2z"/></svg>')
THEME_ICON = ('<svg class="th-ic" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5" '
              'fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="currentColor"/></svg>')
FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M12 2 4 5v6c0 5 3.4 "
           "9.3 8 11 4.6-1.7 8-6 8-11V5z' fill='%234f46e5'/%3E%3Cpath d='M8.5 12.2 11 14.6l4.6-5' fill='none' stroke='%23fff' "
           "stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E")
# Runs before first paint so the stored or preferred theme never flashes.
THEME_INIT = ("<script>(function(){var t;try{t=localStorage.getItem('fg.site.theme')}catch(e){}"
              "if(t!=='light'&&t!=='dark')t=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';"
              "document.documentElement.setAttribute('data-theme',t)})();</script>")

PH_RE = re.compile(r"\{(\w+)\}")
GEN_RE = re.compile(r"(<!-- GEN:([\w-]+) -->)(.*?)(<!-- /GEN:\2 -->)", re.S)
CHIP_RE = re.compile(r'(<a class="claim[^"]*" data-claim="([\w-]+)"[^>]*>)(.*?)(</a>)', re.S)
I18N_RE = re.compile(r'(<(\w+)\b[^>]*?\sdata-i18n(-html)?="([\w]+)"[^>]*>)(.*?)(</\2>)', re.S)
ATTR_RE = re.compile(r'<[^>]*\sdata-i18n-attr="([^"]+)"[^>]*>')
# A "coming" item names the repo path it waits for: <li data-coming="REPRODUCE.md">. Once that path exists,
# --check fails, so the page cannot keep saying "coming" after the work has merged.
COMING_RE = re.compile(r'data-coming="([^"]+)"')
REPO_LINK_RE = re.compile(r"https://github\.com/supermhel/fengarde/(?:blob|tree)/main/([^\s\"'#<>)?]+)")
EXTERNAL_LOAD_RES = [
    re.compile(r"<(?:script|img|iframe|video|audio|source|embed|track)\b[^>]*\ssrc=[\"']?(?:https?:)?//", re.I),
    re.compile(r"<link\b(?![^>]*rel=[\"']?canonical)[^>]*\shref=[\"']?(?:https?:)?//", re.I),
    re.compile(r"url\(\s*[\"']?(?:https?:)?//", re.I),
    re.compile(r"@import", re.I),
    re.compile(r"\bfetch\(\s*[\"'`](?:https?:)?//", re.I),
    re.compile(r"\bposter=[\"']?(?:https?:)?//", re.I),
]


def esc(s: object) -> str:
    return html.escape(str(s), quote=True)


def esc_code(s: object) -> str:
    """Escape register text and show its `backticked` parts as code."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", esc(" ".join(str(s).split())))


# ---------------------------------------------------------------- facts
def views(root: Path) -> list[str]:
    """The console's views: sidebar items in App.tsx, plus Account when it is routed."""
    src = (root / APP_TSX).read_text(encoding="utf-8")
    keys = []
    for k in re.findall(r'\["(\w+)", t\.\1\b', src):
        if k not in keys:
            keys.append(k)
    if not keys:
        raise ValueError(f"{APP_TSX}: no sidebar views found (nav reworded? update views())")
    if '"#/account"' in src or "#/account" in src:
        keys.append("account")
    return keys


def parsers(root: Path) -> list[str]:
    src = (root / check_counts.PARSER_REGISTRY).read_text(encoding="utf-8")
    m = re.search(r"_REGISTRY[^=]*=\s*\{.*?for p in \((.*?)\)\s*\}", src, re.S)
    if not m:
        raise ValueError(f"{check_counts.PARSER_REGISTRY}: built-in _REGISTRY tuple not found")
    return re.findall(r"\b(\w+)Parser\(\)", m.group(1))


def rules(root: Path) -> list[dict]:
    out = []
    for f in sorted((root / "contracts" / "rules").glob("*.yml")):
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        dom = next((d for d, pre in DOMAINS if f.name.startswith(pre)), None)
        if dom is None:
            raise ValueError(f"{f.name}: no site domain for this prefix (add it to DOMAINS in tools/build_site.py)")
        m = doc.get("mitre") or {}
        if isinstance(m, list):
            m = m[0] if m else {}
        level = str(doc.get("level", "")).lower()
        if level not in LEVELS:
            raise ValueError(f"{f.name}: level '{level}' is not one of {LEVELS}")
        out.append({"file": f.name, "title": str(doc.get("title", f.stem)), "level": level,
                    "status": str(doc.get("status", "")), "domain": dom,
                    "tactic": str(m.get("tactic", "") or ""), "technique": str(m.get("technique", "") or "")})
    return out


def facts(root: Path) -> dict:
    t = check_counts.truth(root)
    rl = rules(root)
    rows = claims_mod.load(root)
    tally = {s: sum(1 for r in rows if r.get("status") == s) for s in STATUSES}
    attack_errors: list[str] = []
    attack = site_attack.model(root, attack_errors)
    counts = dict(t)
    counts.update(attack["counts"])
    counts.update(views=len(views(root)), ot_rules=sum(r["domain"] == "ot" for r in rl),
                  ai_rules=sum(r["domain"] == "ai" for r in rl), claims=len(rows),
                  **{"pass": tally["PASS"], "fail": tally["FAIL"], "insufficient": tally["INSUFFICIENT"],
                     "not_tested": tally["NOT TESTED"], "ahead": tally["AHEAD-OF-EVIDENCE"]})
    return {"counts": counts, "rules": rl, "parsers": parsers(root), "claims": rows, "tally": tally,
            "areas": claims_mod.area_tally(rows, claims_mod.load_areas(root)),
            "attack": attack, "attack_errors": attack_errors}


# ---------------------------------------------------------------- strings
def load_strings(root: Path) -> dict:
    data = json.loads((root / STRINGS).read_text(encoding="utf-8"))
    return {"en": data["en"], "de": data["de"]}


def validate_strings(s: dict, known: set[str]) -> list[str]:
    errors = []
    en, de = s["en"], s["de"]
    for k in sorted(set(en) - set(de)):
        errors.append(f"{STRINGS}: key '{k}' has English but no German")
    for k in sorted(set(de) - set(en)):
        errors.append(f"{STRINGS}: key '{k}' has German but no English")
    for k in sorted(set(en) & set(de)):
        pe, pd = set(PH_RE.findall(en[k])), set(PH_RE.findall(de[k]))
        if pe != pd:
            errors.append(f"{STRINGS}: key '{k}' placeholders differ: en {sorted(pe)} de {sorted(pd)}")
        for p in sorted(pe | pd):
            if p not in known:
                errors.append(f"{STRINGS}: key '{k}' uses unknown placeholder {{{p}}}")
        for lang in ("en", "de"):
            if not s[lang][k].strip():
                errors.append(f"{STRINGS}: key '{k}' is empty in {lang}")
    return errors


def fill(text: str, values: dict) -> str:
    return PH_RE.sub(lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), text)


# ---------------------------------------------------------------- blocks
def chip(row: dict, root_prefix: str) -> str:
    st = row["status"]
    return (f'<span class="badge s-{STATUS_CLASS[st]}">{esc(st)}</span>'
            f'<span class="ct">{esc_code(row["claim"])}</span>'
            f'<span class="cid">{esc(row["id"])}</span>')


def block_head(page: tuple, en: dict, vals: dict) -> str:
    key, path, pre = page
    root = "../" if key != "home" else ""
    url = SITE_URL + ("" if key == "home" else key + "/")
    title, desc = fill(en[pre + "_title"], vals), fill(en[pre + "_desc"], vals)
    return "\n".join([
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<title data-i18n="{pre}_title">{esc(title)}</title>',
        f'<meta name="description" data-i18n-attr="content:{pre}_desc" content="{esc(desc)}">',
        '<meta name="color-scheme" content="light dark">',
        '<meta property="og:type" content="website">',
        f'<meta property="og:title" content="{esc(title)}">',
        f'<meta property="og:description" content="{esc(desc)}">',
        f'<meta property="og:url" content="{url}">',
        f'<meta property="og:image" content="{SITE_URL}img/og.png">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<link rel="canonical" href="{url}">',
        f'<link rel="icon" href="{FAVICON}">',
        f'<link rel="preload" href="{root}fonts/archivo-latin-wdth.woff2" as="font" type="font/woff2" crossorigin>',
        f'<link rel="stylesheet" href="{root}site/site.css">',
        THEME_INIT,
    ])


def block_header(page: tuple) -> str:
    key = page[0]
    root = "../" if key != "home" else "./"
    links = []
    for item in NAV:
        if item is None:
            links.append('<span class="nav-sep" aria-hidden="true"></span>')
            continue
        k, s = item
        cur = ' aria-current="page"' if k == key else ""
        links.append(f'<a href="{root}{k}/" data-i18n="{s}"{cur}>x</a>')
    return "\n".join([
        '<a class="skip" href="#main" data-i18n="skip">x</a>',
        '<header class="top">',
        '  <div class="wrap top-row">',
        f'    <a class="mark" href="{root}" aria-label="FENGARDE">{LOGO}<span>FENGARDE</span></a>',
        '    <nav class="nav" data-i18n-attr="aria-label:nav_label" aria-label="x">',
        "      " + "\n      ".join(links),
        "    </nav>",
        '    <span class="spacer"></span>',
        f'    <a class="btn star" id="starBtn" href="{REPO}" data-i18n-attr="aria-label:star_aria" aria-label="x">'
        f'{GH_ICON}<span data-i18n="star">x</span></a>',
        f'    <button class="icon-btn" id="themeBtn" type="button" data-i18n-attr="aria-label:theme_aria" '
        f'aria-label="x">{THEME_ICON}</button>',
        '    <span class="seg" role="group" data-i18n-attr="aria-label:lang_aria" aria-label="x">'
        '<button type="button" data-lang="de" aria-pressed="false">DE</button>'
        '<button type="button" data-lang="en" aria-pressed="true">EN</button></span>',
        "  </div>",
        "</header>",
    ])


def block_footer(page: tuple) -> str:
    key = page[0]
    root = "../" if key != "home" else "./"
    site = " · ".join(f'<a href="{root}{k}/" data-i18n="{s}">x</a>' for k, s in (i for i in NAV if i))
    return "\n".join([
        '<footer class="foot">',
        '  <div class="wrap">',
        f'    <a class="mark" href="{root}" aria-label="FENGARDE">{LOGO}<span>FENGARDE</span></a>',
        '    <div class="foot-row">',
        '      <p data-i18n-html="foot_p_html">x</p>',
        f'      <p class="foot-links">{site}<br><a href="{REPO}">GitHub</a> · <a href="{GH}/README.md">README</a> · '
        f'<a href="{GH}/docs/CLAIMS.md">CLAIMS.md</a> · <a href="{GH}/LICENSE" data-i18n="foot_license">x</a></p>',
        "    </div>",
        "  </div>",
        "</footer>",
    ])


def block_tally(f: dict, root_prefix: str) -> str:
    total = len(f["claims"]) or 1
    bar, legend = [], []
    for st in STATUSES:
        n = f["tally"][st]
        cls = STATUS_CLASS[st]
        if n:
            bar.append(f'<span class="seg-{cls}" style="flex:{n}" title="{esc(st)}: {n}"></span>')
        legend.append(f'<li><a href="{root_prefix}claims/#status={cls}"><span class="badge s-{cls}">{esc(st)}</span>'
                      f'<b class="n">{n}</b><span class="m" data-i18n="{STATUS_KEY[st]}">x</span></a></li>')
    label = esc(", ".join(f"{st} {f['tally'][st]}" for st in STATUSES))
    return (f'<div class="tally-bar" role="img" aria-label="{label}">'
            + "".join(bar) + f'</div>\n<ul class="tally-legend" data-total="{total}">' + "".join(legend) + "</ul>")


def block_area_tally(f: dict) -> str:
    """Claims per SSOT.md section 1 area (SSOT split, #246): the same counts as docs/CLAIMS.md's area table."""
    head = "".join(f'<th scope="col"><span class="badge s-{STATUS_CLASS[st]}">{esc(st)}</span></th>' for st in STATUSES)
    # the box scrolls sideways on a phone: focusable and named, so that the arrow keys reach it in every browser
    out = ['<div class="area-tally-wrap" tabindex="0" role="region" aria-labelledby="areasH"><table class="area-tally">',
           '<thead><tr><th scope="col" data-i18n="cl_area_th">x</th><th scope="col" data-i18n="cl_area_total">x</th>'
           f'{head}</tr></thead><tbody>']
    for t in f["areas"]:
        cells = "".join(f'<td class="n{" z" if not t[st] else ""}">{t[st]}</td>' for st in STATUSES)
        out.append(f'<tr><th scope="row">{esc(t["title"])} <span class="mono slug">{esc(t["slug"])}</span></th>'
                   f'<td class="n tot">{t["total"]}</td>{cells}</tr>')
    out.append("</tbody></table></div>")
    return "\n".join(out)


def block_rules(f: dict) -> str:
    out = []
    for dom, _ in DOMAINS:
        rl = [r for r in f["rules"] if r["domain"] == dom]
        rl.sort(key=lambda r: (LEVELS.index(r["level"]), r["title"].lower()))
        out.append(f'<section class="rdom" id="{dom}"><div class="rdom-h"><h2 class="cond" data-i18n="dom_{dom}">x</h2>'
                   f'<span class="rdom-n mono">{len(rl)}</span></div><ul class="rlist">')
        for r in rl:
            tag = " · ".join(x for x in (r["tactic"], r["technique"]) if x) or "—"
            exp = ' <span class="exp" data-i18n="ru_exp">x</span>' if r["status"] == "experimental" else ""
            out.append(f'<li class="rl"><span class="lv {r["level"]}" data-i18n="lv_{r["level"]}">x</span>'
                       f'<span class="rt">{esc(r["title"])}{exp}</span>'
                       f'<span class="mt mono">{esc(tag)} · '
                       f'<a href="{GH}/contracts/rules/{esc(r["file"])}">{esc(r["file"])}</a></span></li>')
        out.append("</ul></section>")
    return "\n".join(out)


def block_parsers(f: dict) -> str:
    return '<ul class="plist">' + "".join(f'<li class="mono">{esc(p)}</li>' for p in f["parsers"]) + "</ul>"


def block_claims(f: dict) -> str:
    out = []
    for r in f["claims"]:
        st = r["status"]
        ev = []
        for e in r.get("evidence") or []:
            item = f'<a href="{GH}/{esc(e["path"])}">{esc(e["path"])}</a>'
            if e.get("cmd"):
                item += f' <code>{esc(e["cmd"])}</code>'
            ev.append(f"<li>{item}</li>")
        anchor = r.get("readme") or r.get("anchor")
        where = r["source"] + (f" › {anchor}" if anchor else "")
        note = (f'<details><summary data-i18n="cl_note">x</summary><p>{esc_code(r["note"])}</p></details>'
                if r.get("note") else "")
        out.append(
            f'<article class="crow" id="{esc(r["id"])}" data-status="{STATUS_CLASS[st]}">'
            f'<div class="crow-l"><span class="badge s-{STATUS_CLASS[st]}">{esc(st)}</span>'
            f'<a class="cid mono" href="#{esc(r["id"])}">{esc(r["id"])}</a>'
            f'<span class="runs mono">{esc(r["runs_in"])}</span></div>'
            f'<div class="crow-r"><p class="ctext">{esc_code(r["claim"])}</p>'
            f'<p class="cwhere mono">{esc(where)}</p>'
            f'<ul class="cev mono">{"".join(ev)}</ul>'
            f'<p class="cexit"><b data-i18n="cl_th_exit">x</b> {esc_code(r["exit"])}</p>{note}</div>'
            "</article>")
    return "\n".join(out)


def block_attack_tally(f: dict) -> str:
    c = f["attack"]["counts"]
    items = []
    for st, n in (("fired", c["at_fired"]), ("notex", c["at_notex"]), ("waived", c["at_waived"])):
        cls, key = AT_STATUS[st]
        items.append(f'<li><a href="#how"><span class="badge {cls}" data-i18n="{key}">x</span>'
                     f'<b class="n">{n}</b><span class="m" data-i18n="{key}_m">x</span></a></li>')
    return f'<ul class="tally-legend at-tally" data-total="{c["at_total"]}">' + "".join(items) + "</ul>"


def _at_rule(r: dict) -> str:
    exp = ' <span class="exp" data-i18n="ru_exp">x</span>' if r["experimental"] else ""
    comp = ' <span class="exp" data-i18n="at_companion">x</span>' if r["companion"] else ""
    waiv = ""
    if r["waiver"]:
        w = r["waiver"]
        waiv = (f'<p class="waiv"><span class="badge s-waived" data-i18n="at_st_waived">x</span> '
                f'<span class="mono">{esc(w["date"])}</span> {esc_code(w["reason"])}</p>')
    return (f'<li class="rl"><span class="lv {esc(r["level"])}" data-i18n="lv_{esc(r["level"])}">x</span>'
            f'<span class="rt">{esc(r["title"])}{exp}{comp}</span>'
            f'<span class="mt mono"><a href="{GH}/contracts/rules/{esc(r["file"])}">{esc(r["file"])}</a> · '
            f'<span data-i18n="at_fed_by">x</span> {esc(", ".join(r["feeds"]) or "—")}</span>{waiv}</li>')


def block_attack(f: dict) -> str:
    techs = f["attack"]["techniques"]
    out = []
    for fw, (sid, key) in AT_SECTIONS.items():
        tl = [t for t in techs if t["framework"] == fw]
        if not tl:
            continue
        out.append(f'<section class="rdom" id="{sid}"><div class="rdom-h"><h2 class="cond" data-i18n="{key}">x</h2>'
                   f'<span class="rdom-n mono">{len(tl)}</span></div>')
        for t in tl:
            cls, skey = AT_STATUS[t["status"]]
            steps = ""
            if t["steps"]:
                steps = ('<details><summary data-i18n="at_steps">x</summary><ul class="steps mono">'
                         + "".join(f"<li>{esc(s)}</li>" for s in t["steps"]) + "</ul></details>")
            out.append(
                f'<article class="trow" id="{esc(t["id"])}" data-status="{t["status"]}">'
                f'<div class="trow-l"><a class="tid mono" href="{esc(t["url"])}">{esc(t["id"])}</a>'
                f'<span class="badge {cls}" data-i18n="{skey}">x</span>'
                f'<span class="tmeta mono"><span data-i18n="at_tactic">x</span> {esc(t["tactic"])}</span>'
                f'<span class="tmeta mono"><span data-i18n="at_verified">x</span> {esc(t["verified"])}</span></div>'
                f'<div class="trow-r"><ul class="rlist one">{"".join(_at_rule(r) for r in t["rules"])}</ul>'
                f'<p class="tfeeds"><b data-i18n="at_feeds">x</b> '
                + "".join(f'<span class="pchip mono">{esc(p)}</span>' for p in t["feeds"])
                + f"</p>{steps}</div></article>")
        out.append("</section>")
    return "\n".join(out)


def block_attack_untagged(f: dict) -> str:
    rows = []
    for r in f["attack"]["untagged"]:
        date = f'<span class="mono">{esc(r["date"])}</span> ' if r["date"] else ""
        rows.append(f'<li class="rl"><span class="lv none">—</span><span class="rt">{esc(r["title"])}</span>'
                    f'<span class="mt mono"><a href="{GH}/contracts/rules/{esc(r["file"])}">{esc(r["file"])}</a>'
                    f'</span><p class="waiv">{date}{esc_code(r["reason"])}</p></li>')
    return '<ul class="rlist one">' + "".join(rows) + "</ul>"


# ---------------------------------------------------------------- render
def render_page(text: str, page: tuple, f: dict, s: dict, errors: list[str]) -> str:
    key, path, _ = page
    en = s["en"]
    vals = dict(f["counts"], gh=GH, tree=TREE, repo=REPO)
    root_prefix = "../" if key != "home" else ""
    ids = {r["id"]: r for r in f["claims"]}
    blocks = {
        "head": lambda: block_head(page, en, vals),
        "header": lambda: block_header(page),
        "footer": lambda: block_footer(page),
        "tally": lambda: block_tally(f, root_prefix),
        "area-tally": lambda: block_area_tally(f),
        "rules": lambda: block_rules(f),
        "parsers": lambda: block_parsers(f),
        "claims": lambda: block_claims(f),
        "attack-tally": lambda: block_attack_tally(f),
        "attack": lambda: block_attack(f),
        "attack-untagged": lambda: block_attack_untagged(f),
    }

    def gen(m: re.Match) -> str:
        name = m.group(2)
        if name not in blocks:
            errors.append(f"{path}: unknown block GEN:{name}")
            return m.group(0)
        return f"{m.group(1)}\n{blocks[name]()}\n{m.group(4)}"

    text = GEN_RE.sub(gen, text)

    def chipsub(m: re.Match) -> str:
        cid = m.group(2)
        if cid not in ids:
            errors.append(f"{path}: data-claim '{cid}' is not a row in docs/claims.yml")
            return m.group(0)
        return m.group(1) + chip(ids[cid], root_prefix) + m.group(4)

    text = CHIP_RE.sub(chipsub, text)

    def i18n(m: re.Match) -> str:
        k, is_html = m.group(4), bool(m.group(3))
        if k not in en:
            errors.append(f"{path}: data-i18n key '{k}' is not in {STRINGS}")
            return m.group(0)
        if f"<{m.group(2)}" in m.group(5):
            errors.append(f"{path}: element for '{k}' nests another <{m.group(2)}>; use a different wrapper")
            return m.group(0)
        v = fill(en[k], vals)
        return m.group(1) + (v if is_html else esc(v)) + m.group(6)

    text = I18N_RE.sub(i18n, text)

    def attrs(m: re.Match) -> str:
        tag = m.group(0)
        for pair in m.group(1).split(","):
            attr, _, k = pair.partition(":")
            if k not in en:
                errors.append(f"{path}: data-i18n-attr key '{k}' is not in {STRINGS}")
                continue
            v = esc(fill(en[k], vals))
            if re.search(rf'\s{attr}="[^"]*"', tag):
                tag = re.sub(rf'(\s{attr}=")[^"]*(")', lambda mm: mm.group(1) + v + mm.group(2), tag, count=1)
            else:
                errors.append(f"{path}: element with data-i18n-attr '{attr}' needs a placeholder {attr}=\"\"")
        return tag

    return ATTR_RE.sub(attrs, text)


def data_js(f: dict, s: dict) -> str:
    payload = {"counts": f["counts"], "vars": {"gh": GH, "tree": TREE, "repo": REPO}, "strings": s}
    body = json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True)
    return ("// GENERATED by tools/build_site.py from docs/site/strings.json and the repository. Do not edit.\n"
            f"window.FG = {body};\n")


def lint(root: Path, rendered: dict[str, str], s: dict) -> list[str]:
    errors = []
    texts = dict(rendered)
    for extra in ("docs/site/site.css", "docs/site/site.js"):
        p = root / extra
        if p.exists():
            texts[extra] = p.read_text(encoding="utf-8")
    for path, text in texts.items():
        for rx in EXTERNAL_LOAD_RES:
            for m in rx.finditer(text):
                errors.append(f"{path}: loads from another host: {m.group(0)[:90]!r}")
    for path, text in rendered.items():
        for rel in COMING_RE.findall(text):
            if (root / rel).exists():
                errors.append(f"{path}: {rel} now exists in the repository but the page still marks it as coming; "
                              "link it and drop the coming item")
    corpus = dict(rendered)
    corpus[str(STRINGS)] = json.dumps(s, ensure_ascii=False)
    for path, text in corpus.items():
        for rel in sorted(set(REPO_LINK_RE.findall(text))):
            rel = rel.rstrip(".,;:")
            if not (root / rel).exists():
                errors.append(f"{path}: links to {rel}, which does not exist in the repository")
    return errors


def build(root: Path) -> tuple[dict[Path, str], list[str]]:
    errors: list[str] = []
    s = load_strings(root)
    f = facts(root)
    errors += f["attack_errors"]
    known = set(f["counts"]) | {"gh", "tree", "repo", "n", "a", "r", "ip", "e", "b"}
    errors += validate_strings(s, known)
    out: dict[Path, str] = {}
    rendered: dict[str, str] = {}
    for page in PAGES:
        p = root / page[1]
        if not p.exists():
            errors.append(f"{page[1]}: page missing")
            continue
        src = p.read_text(encoding="utf-8").replace("\r\n", "\n")
        new = render_page(src, page, f, s, errors)
        out[p] = new
        rendered[page[1]] = new
    out[root / DATA_JS] = data_js(f, s)
    errors += lint(root, rendered, s)
    return out, errors


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if a generated part is stale (no write)")
    ap.add_argument("--root", type=Path, default=root, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    try:
        out, errors = build(args.root)
    except (OSError, ValueError, KeyError, yaml.YAMLError, json.JSONDecodeError) as e:
        print(f"[FAIL] {e!r}")
        return 1
    for err in errors:
        print(f"[FAIL] {err}")
    if errors:
        return 1
    stale = []
    for p, text in out.items():
        cur = p.read_text(encoding="utf-8").replace("\r\n", "\n") if p.exists() else None
        if cur != text:
            stale.append(p)
            if not args.check:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
    rel = [p.relative_to(args.root).as_posix() for p in stale]
    if args.check:
        if stale:
            print(f"[FAIL] generated site parts are stale ({', '.join(rel)}); run: python tools/build_site.py")
            return 1
        print(f"[OK] site current: {len(PAGES)} pages, both languages complete, counts from the repo, no third-party loads")
        return 0
    print(f"[OK] site built ({len(rel)} file(s) rewritten{': ' + ', '.join(rel) if rel else ''})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
