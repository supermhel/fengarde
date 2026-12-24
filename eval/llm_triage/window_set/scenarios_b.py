"""The second ten rules of the window set. See scenarios.py."""
from __future__ import annotations

import raws as r
from raws import HOUR, MIN, SEC, block, spread
from scenarios import EARLIER, FROM, SCATTERED, VALUES, WHO, add, again, case, pair, rotate

NAME = "event.dst_endpoint.hostname"


def lookups(client, names, gap=1100, kind="A"):
    """names: a function of k that gives 40 names."""
    return lambda t, k=0: spread(t, names(k), gap, lambda q, n: r.query(q, client, n, kind))


def noise(n, seed, alphabet="abcdefghijklmnopqrstuvwxyz0123456789"):
    """Letters that look random and are the same on every machine."""
    import hashlib
    d = hashlib.sha256(seed.encode()).digest() + hashlib.sha256((seed + "+").encode()).digest()
    return "".join(alphabet[b % len(alphabet)] for b in d[:n])


# ------------------------------------------------------------------ 7 common_dns_exfil
R = "common_dns_exfil"
TLD = ["biz", "top", "info", "xyz", "club"]
SITES = ["fonts.typeserve.example", "static.newsportal.example", "img.newsportal.example", "ads.bannerhub.example",
         "consent.cookiebar.example", "video.streambox.example", "maps.cityguide.example", "weather.meteo.example"]
add(pair(R, "random-names", case(
    "none", "A machine looks up dozens of made-up domains that look like random letters, as malware does to find its server.",
    [NAME, VALUES], lookups("10.10.12.44", lambda k: [f"{noise(11, f'a{i}')}.{TLD[i % 5]}" for i in range(40)])),
    case("other", "Someone opens a news page that loads fonts, adverts and pictures from many firms; the machine had uploaded a film.",
         [NAME, VALUES], lookups("10.10.12.71", lambda k: [f"{s.split('.')[0]}{i // 8 or ''}.{s.split('.', 1)[1]}"
                                                           for i in range(40) for s in [SITES[i % 8]]]),
         lambda t, b: [r.big_upload(t - 4 * HOUR, "10.10.12.71", "192.0.2.150", 4)])))
INNER = ["dc01", "dc02", "ca01", "vcenter", "backup", "sql-hr", "sql-fin", "sap-prd", "fileserver", "exchange", "vpn", "radius",
         "jenkins", "gitlab", "nas01", "printsrv", "sharepoint", "citrix", "wsus", "sccm"]
add(pair(R, "inner-names", case(
    "same", "A client asks one after another for the names servers usually have, in two internal zones, several times.",
    [NAME, VALUES, EARLIER],
    lookups("10.10.13.20", lambda k: [f"{n}.{z}.corp.example" for z in ("hq", "plant") for n in rotate(INNER, k)], 700),
    again(3, 50 * MIN)),
    case("none", "The mail server looks up the mail hosts of the firms that get the invoice run.",
         [NAME, VALUES],
         lookups("10.10.2.25", lambda k: [f"mx.{a}-{b}.example" for a in ("muehle", "holzbau", "praxis", "autohaus", "gaertnerei")
                                          for b in ("adler", "bergmann", "conrad", "dietz", "engel", "frank", "graf", "hahn")], 900, "MX"))))
add(pair(R, "reverse-lookups", case(
    "other", "After trying closed ports, a client asks for the names behind every address of the server network in order.",
    [NAME, VALUES, EARLIER], lookups("10.10.14.9", lambda k: [f"{i}.2.30.10.in-addr.arpa" for i in range(10, 50)], 500, "PTR"),
    lambda t, b: spread(t - 11 * MIN, [21, 22, 23, 80, 135, 139, 389, 443, 445, 1433, 3306, 3389, 5432, 5985, 8080, 8443], SEC,
                        lambda q, p: r.conn(q, "10.10.14.9", "10.30.2.15", p))),
    case("same", "The web log report turns the visitors' addresses into names, every few hours.",
         [NAME, VALUES, EARLIER],
         lookups("10.10.2.60", lambda k: [f"{(i * 37 + k * 11) % 254 + 1}.{(i * 53) % 200}.{(i * 29) % 90 + 18}.{(i * 17 + 5) % 150 + 40}"
                                          ".in-addr.arpa" for i in range(40)], 900, "PTR"), again(5, 4 * HOUR))))
GUESS = ["admin", "dev", "test", "staging", "old", "beta", "intranet", "portal", "api", "mail", "ftp", "git", "jira", "vpn", "db",
         "backup", "demo", "shop", "crm", "erp"]
add(pair(R, "guessing-hosts", case(
    "same", "One client guesses host names of two partner firms from a word list, in rounds.",
    [NAME, VALUES, EARLIER],
    lookups("10.10.15.3", lambda k: [f"{g}.{d}" for d in (f"partner-a{k}.example", f"partner-b{k}.example") for g in GUESS], 300),
    again(2, 30 * MIN)),
    case("none", "A new notebook fetches updates and settings from its makers after first start.",
         [NAME, VALUES],
         lookups("10.10.15.88", lambda k: [f"{h}.{d}.example" for d in ("osupdate", "drivers", "officecdn", "telemetry", "store")
                                           for h in ("cdn1", "cdn2", "login", "config", "delta", "assets", "sls", "geo")], 1000)), dev=True))

# ------------------------------------------------------------------ 8 common_dns_tunnel_by_domain
R = "common_dns_tunnel_by_domain"


def shared(clients, names, gap=1100):
    """The clients take turns, so none of them asks for 40 names itself."""
    return lambda t, k=0: spread(t, list(enumerate(names(k))), gap,
                                 lambda q, x: r.query(q, clients[x[0] % len(clients)], x[1]))


HEX, B32 = "0123456789abcdef", "abcdefghijklmnopqrstuvwxyz234567"
add(pair(R, "long-chunks", case(
    "none", "Four machines send data out piece by piece as long random labels under one domain.",
    [NAME, VALUES], shared(block("10.10.21.31", 4), lambda k: [f"{noise(52, f'x{i}', B32)}.sync-cdn.example" for i in range(40)])),
    case("same", "The office machines load the shop pages of many small firms that share one shop provider, as every day.",
         [NAME, VALUES, EARLIER],
         shared(block("10.10.22.60", 4), lambda k: [f"{a}-{b}.shopbase.example" for a in ("kaffee", "leder", "imkerei", "papier", "wein")
                                                    for b in ("rot", "nord", "alt", "zwei", "tal", "hof", "see", f"k{k}")]), again(4, 3 * HOUR))))
add(pair(R, "numbered-chunks", case(
    "same", "Numbered hex pieces under one domain, from the same machines in several rounds: a file leaves in parts.",
    [NAME, VALUES, EARLIER],
    shared(block("10.10.23.11", 3), lambda k: [f"{i:04d}.{noise(40, f'n{k}{i}', HEX)}.telemetry-hub.example" for i in range(40)], 900),
    again(4, 40 * MIN)),
    case("other", "People look at a map; it loads its picture tiles from numbered hosts. One of the machines ran an admin's setup before.",
         [NAME, VALUES, EARLIER],
         shared(block("10.10.24.80", 3), lambda k: [f"tile-{i // 8 + 10}-{i % 8 + 540}.citymap.example" for i in range(40)], 900),
         lambda t, b: [r.big_upload(t - k * 5 * HOUR, "10.10.24.80", "192.0.2.77", 2) for k in (1, 2)])))
add(pair(R, "host-names-in-queries", case(
    "other", "Names of internal machines and people travel out in lookups; the sender probed closed ports before.",
    [NAME, VALUES, EARLIER],
    shared(block("10.10.25.17", 4), lambda k: [f"{u}.ws-{1100 + i}.{noise(16, f'h{i}', HEX)}.cdn-metrics.example"
                                               for i, u in enumerate(["jkeller", "mvogel", "afranke", "tlang"] * 10)]),
    lambda t, b: spread(t - 25 * MIN, [22, 23, 80, 88, 135, 139, 389, 443, 445, 636, 1433, 3268, 3306, 3389, 5985, 9389], SEC,
                        lambda q, p: r.conn(q, "10.10.25.20", "10.30.2.10", p))),
    case("none", "Several people watch the works meeting; the video service spreads the stream over numbered edge hosts.",
         [NAME, VALUES],
         shared(block("10.10.26.40", 4), lambda k: [f"edge{i:02d}-{c}.livevideo.example" for c in ("fra", "muc", "ber", "ham")
                                                    for i in range(1, 11)]))))
add(pair(R, "base32-again", case(
    "other", "Random labels of equal length under one young domain, after an encoded program download traffic of 1 GiB went out.",
    [NAME, VALUES, EARLIER], shared(block("10.10.27.5", 3), lambda k: [f"{noise(48, f'b{i}', B32)}.imgcache.example" for i in range(40)], 800),
    lambda t, b: [r.big_upload(t - 50 * MIN, "10.10.27.5", "203.0.113.61", 1)]),
    case("other", "The branch offices fetch the menus of the canteen firm, one host per site; one machine sent a large backup at night.",
         [NAME, VALUES, EARLIER],
         shared(block("10.10.28.9", 3), lambda k: [f"standort-{c}{i}.kantine.example" for c in ("nord", "sued", "ost", "west")
                                                   for i in range(1, 11)]),
         lambda t, b: [r.big_upload(t - 9 * HOUR, "10.10.28.9", "192.0.2.201", 6)]), dev=True))

# ------------------------------------------------------------------ 9 common_impossible_travel
R = "common_impossible_travel"
MFA = "event.unmapped.cloud.mfa_used"


def aws(user, first, last, mfa, apart=12 * MIN):
    return lambda t, k=0: [r.aws_login(t - apart, user, first if k % 2 == 0 else last, mfa), r.aws_login(t, user, last if k % 2 == 0 else first, mfa)]


def ssh2(user, host, first, last, apart=12 * MIN):
    return lambda t, k=0: [r.ssh_ok(t - apart, host, user, first), r.ssh_ok(t, host, user, last)]


def m365(user, first, last, apart=12 * MIN):
    return lambda t, k=0: [r.m365_login(t - apart, user, first), r.m365_login(t, user, last)]


add(pair(R, "cloud-console", case(
    "none", "Minutes after the owner signed in, someone else opens the cloud console from another country without a second factor.",
    [MFA, VALUES], aws("billing-ops", "192.0.2.18", "203.0.113.77", False)),
    case("same", "The company's network service sends this user out through two countries in turn, with a second factor, all day.",
         [MFA, EARLIER], aws("platform-eng", "192.0.2.40", "203.0.113.88", True), again(6, 2 * HOUR))))
add(pair(R, "mailbox-taken", case(
    "other", "After many failed attempts from changing addresses, a sign-in from another country succeeds.",
    [VALUES, EARLIER], m365("v.engel@corp.example", "192.0.2.61", "203.0.113.120"),
    lambda t, b: spread(t - 35 * MIN, rotate(SCATTERED, 3)[:9], 25 * SEC, lambda q, ip: r.m365_fail(q, "v.engel@corp.example", ip))),
    case("none", "A business traveller lands, switches the phone on and leaves the hotel network of the morning behind.",
         [VALUES], m365("c.adler@corp.example", "192.0.2.93", "203.0.113.133", 55 * MIN),
         arguable="the request does not show the trip; only the lack of any other sign speaks for it")))
add(pair(R, "server-login", case(
    "same", "An account signs on to a server from two countries at the same time, for hours: two people use it.",
    [VALUES, EARLIER], ssh2("t.weiss", "build05", "192.0.2.111", "203.0.113.166", 2 * MIN), again(5, 70 * MIN),
    arguable="a network service with exits in two countries would look the same"),
    case("other", "An administrator on call signs on over two network exits; the night's planned work raised alerts before.",
         [VALUES, EARLIER], ssh2("g.lorenz", "build09", "192.0.2.120", "203.0.113.171", 9 * MIN),
         lambda t, b: [r.privileged_logon(t - 5 * HOUR, "g.lorenz", "build09", "10.20.4.66"),
                       r.service_created(t - 4 * HOUR, "g.lorenz", "build09", "10.20.4.66", "BuildAgent",
                                         "C:\\Program Files\\Build\\agent.exe")],
         arguable="a stolen administrator account could leave the same alerts")))
add(pair(R, "cloud-root-helper", case(
    "none", "An access without second factor from abroad follows the owner's own sign-in within three minutes.",
    [MFA, VALUES], aws("db-snapshots", "2001:db8:140::7", "203.0.113.181", False, 3 * MIN)),
    case("same", "A consultant switches between two network exits with a second factor, as on the hours before.",
         [MFA, EARLIER], aws("consult-hr", "2001:db8:150::7", "203.0.113.190", True), again(3, 3 * HOUR)), dev=True))

# ------------------------------------------------------------------ 10 common_lateral_movement
R = "common_lateral_movement"


def visits(user, hosts, ip, wks, gap=35 * SEC):
    return lambda t, k=0: spread(t, hosts, gap, lambda q, h: r.win_logon(q, user, h, ip, wks))


add(pair(R, "key-servers", case(
    "other", "After a run of wrong passwords the account reaches the most valuable servers of every department.",
    [VALUES, EARLIER], visits("s.krause", ["HR-DB1", "FIN-FS1", "BACKUP01", "DC01", "ERP-APP1"], "10.20.11.52", "WS-2052"),
    lambda t, b: spread(t - 9 * MIN, range(11), 4 * SEC, lambda q, i: r.ad_fail(q, "s.krause", "10.20.11.52", "WS-2052"))),
    case("none", "An administrator installs the same update on five equal web servers, one after another.",
         [VALUES], visits("w.ulrich", ["WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-05"], "10.20.4.71", "ADM-PC3", 50 * SEC))))
add(pair(R, "clerk-everywhere", case(
    "none", "The account of a warehouse clerk signs on to unrelated servers within seconds.",
    [VALUES, WHO], visits("lager.sued", ["PAYROLL-DB", "DC02", "LAB-NAS", "CEO-NB01", "SCADA-GW"], "10.20.12.19", "SCANNER-PC7", 8 * SEC)),
    case("same", "The inventory service visits the file servers of the branches every hour in the same order.",
         [VALUES, WHO, EARLIER], visits("svc_assetinv", ["BR01-FS", "BR02-FS", "BR03-FS", "BR04-FS", "BR05-FS"], "10.20.2.33", "SRV-INV1", 20 * SEC),
         again(9, HOUR))))
add(pair(R, "management-plane", case(
    "same", "One workstation signs on again and again to the systems that control all others: directory, certificates, backup.",
    [VALUES, EARLIER], visits("q.reuter", ["CA01", "DC03", "VCENTER1", "BACKUP02", "SCCM01"], "10.20.13.8", "WS-2211", 15 * SEC), again(3, 45 * MIN)),
    case("other", "The help desk visits the notebooks of one team that got new rights this morning.",
         [VALUES, EARLIER], visits("hd.martin", ["NB-3301", "NB-3302", "NB-3303", "NB-3304", "NB-3305"], "10.20.4.80", "HELPDESK-2", 55 * SEC),
         lambda t, b: [r.group_grant(t - (90 + 4 * i) * MIN, "hd.martin", m, "DC01", "10.20.4.80")
                       for i, m in enumerate(["p.lang", "o.beck", "z.kaya"])])))
add(pair(R, "after-script", case(
    "other", "An encoded script and a service set up by hand, then logons to servers of all kinds.",
    [VALUES, EARLIER], visits("e.hartl", ["SQL-CRM", "MAIL01", "DC04", "NAS-LEGAL", "JUMP-OT"], "10.20.14.27", "WS-2340", 10 * SEC),
    lambda t, b: [r.encoded_powershell(t - 22 * MIN, "e.hartl", "WS-2340", "10.20.14.27"),
                  r.service_created(t - 20 * MIN, "e.hartl", "WS-2340", "10.20.14.27", "wsupd", "C:\\Users\\Public\\w.exe")]),
    case("none", "A database administrator checks the five nodes of one cluster.",
         [VALUES], visits("dba.horst", ["PG-NODE1", "PG-NODE2", "PG-NODE3", "PG-NODE4", "PG-NODE5"], "10.20.4.88", "ADM-PC9", 45 * SEC)), dev=True))

# ------------------------------------------------------------------ 11 common_lateral_movement_by_source
R = "common_lateral_movement_by_source"


def many_users(rows, ip, wks, gap=30 * SEC):
    return lambda t, k=0: spread(t, rows, gap, lambda q, x: r.win_logon(q, x[0], x[1], ip, wks))


add(pair(R, "one-notebook-many-people", case(
    "none", "From the notebook of one employee five different people sign on to servers within half a minute.",
    [FROM, VALUES], many_users([("a.busch", "FIN-FS2"), ("svc_mail", "MAIL02"), ("r.jung", "HR-DB2"), ("dom.admin2", "DC05"), ("l.sauer", "NAS-RND")],
                               "10.20.15.44", "NB-JUNG", 7 * SEC)),
    case("other", "The jump host of the IT team: each administrator goes to a server of their own. A service was set up there before.",
         [FROM, VALUES, EARLIER], many_users([("adm.ruf", "WEB-11"), ("adm.ley", "WEB-12"), ("adm.oz", "MAIL03"), ("adm.gut", "WEB-13"), ("adm.ritt", "WEB-14")],
                                             "10.20.4.5", "JUMP01", 50 * SEC),
         lambda t, b: [r.group_grant(t - 5 * HOUR, "adm.ruf", "adm.neu", "DC01", "10.20.4.5"),
                       r.privileged_logon(t - 8 * HOUR, "adm.gut", "JUMP01", "10.20.4.5")])))
add(pair(R, "copied-passwords", case(
    "same", "The same desktop signs on as one stranger after another, in waves.",
    [FROM, VALUES, EARLIER], many_users([("j.funk", "ERP-APP2"), ("svc_backupex", "BACKUP03"), ("m.pohl", "LEGAL-FS"), ("adm.sql", "SQL-FIN2"), ("k.thoma", "DC06")],
                                        "10.20.16.61", "WS-2502", 6 * SEC), again(2, 25 * MIN)),
    case("none", "At eight o'clock a class signs on through the terminal gateway; each pupil lands on a session host.",
         [FROM, VALUES], many_users([(f"schueler{n}", f"RDS-{i:02d}") for i, n in enumerate((14, 3, 22, 9, 17), 1)], "10.20.4.6", "RDGATEWAY1", 40 * SEC))))
add(pair(R, "after-spray", case(
    "other", "The address first tried one password on many accounts; now it signs on with five that worked.",
    [FROM, VALUES, EARLIER], many_users([("b.hein", "FS-SALES"), ("t.ernst", "CRM-APP1"), ("u.pape", "PROJ-NAS"), ("n.zorn", "SQL-CRM2"), ("c.lutz", "MAIL04")],
                                        "10.20.17.70", "WS-2611", 12 * SEC),
    lambda t, b: spread(t - 16 * MIN, ["b.hein", "t.ernst", "u.pape", "n.zorn", "c.lutz", "i.wirth", "d.moll", "s.heck", "g.rapp"], 36 * SEC,
                        lambda q, u: r.ad_fail(q, u, "10.20.17.70"))),
    case("same", "The print room computer: whoever fetches a print signs on, all day.",
         [FROM, VALUES, EARLIER], many_users([(f"mitarb{n}", f"PRINT-0{i}") for i, n in enumerate((201, 317, 288, 402, 176), 1)], "10.20.18.3", "PRINTROOM-PC", 55 * SEC),
         again(5, 70 * MIN))))
add(pair(R, "lab-desktop", case(
    "none", "A laboratory computer signs on as administrators of four different systems within seconds.",
    [FROM, VALUES], many_users([("adm.sap", "SAP-PRD1"), ("adm.vm", "VCENTER3"), ("adm.bkp", "BACKUP05"), ("adm.net", "NMS-01"), ("krbadmin", "DC07")],
                               "10.20.19.12", "LAB-PC22", 5 * SEC)),
    case("same", "The service desk gateway opens the session hosts for agent after agent, like every shift.",
         [FROM, VALUES, EARLIER], many_users([(f"agent{n}", f"CALL-SH{i}") for i, n in enumerate((31, 8, 45, 12, 27), 1)], "10.20.4.7", "CALLGW1", 45 * SEC),
         again(3, 4 * HOUR)), dev=True))

# ------------------------------------------------------------------ 12 common_credential_stuffing
R = "common_password_spray"


def pool(user, addresses, gap=30 * SEC):
    return lambda t, k=0: spread(t, addresses, gap, lambda q, ip: r.m365_fail(q, user, ip))


add(pair(R, "payroll", case(
    "none", "Eight unrelated networks try the payroll account within minutes.",
    [WHO, VALUES], pool("payroll@corp.example", rotate(SCATTERED, 2)[:7] + ["198.18.44.17"], 15 * SEC)),
    case("none", "The phone of an employee changes its address within one mobile provider's pool and retries an old password.",
         [WHO, VALUES], pool("h.wendt@corp.example", block("198.18.44.8", 8)))))
add(pair(R, "board-member", case(
    "same", "Every hour another set of scattered addresses works on the account of a board member.",
    [WHO, VALUES, EARLIER], lambda t, k=0: pool("vorstand.klein@corp.example", rotate(SCATTERED[4:16], 5 * k)[:7] + ["198.18.71.90"], 20 * SEC)(t),
    again(4, HOUR)),
    case("same", "A car with built-in mail retries every hour through the pool of its network provider.",
         [WHO, VALUES, EARLIER], pool("o.reich@corp.example", block("198.18.71.83", 8), 25 * SEC), again(5, HOUR))))
add(pair(R, "already-inside", case(
    "other", "The mailbox already forwards mail outside; now strangers from many networks try it again.",
    [VALUES, EARLIER], pool("i.stark@corp.example", rotate(SCATTERED, 11)[:7] + ["198.19.8.3"], 12 * SEC),
    lambda t, b: [r.mail_forward(t - 3 * HOUR, "i.stark@corp.example", "192.0.2.14", "copy@post.example.net")]),
    case("other", "An administrator's second phone retries from one pool after the password change that ended the night's work.",
         [VALUES, EARLIER], pool("r.nagel@corp.example", block("198.19.8.96", 8)),
         lambda t, b: [r.privileged_logon(t - 4 * HOUR, "r.nagel@corp.example", "SRV-MX1", "10.20.4.95"),
                       r.group_grant(t - 5 * HOUR, "r.nagel@corp.example", "svc_mx", "DC01", "10.20.4.95")])))
add(pair(R, "helpdesk-box", case(
    "same", "Scattered addresses return to the help desk mailbox for the third time.",
    [VALUES, EARLIER], lambda t, k=0: pool("helpdesk@corp.example", rotate(SCATTERED[10:21], 4 * k)[:7] + ["198.19.60.2"], 18 * SEC)(t), again(2, 90 * MIN)),
    case("other", "The tablet of a planner retries from one pool; the planner's account runs a daily task that was renewed.",
         [VALUES, EARLIER], pool("e.lindau@corp.example", block("198.19.60.40", 8)),
         lambda t, b: [r.task_created(t - 2 * HOUR, "e.lindau@corp.example", "NB-LINDAU", "10.20.4.99", "Plan", "C:\\Plan\\p.exe")]), dev=True))

# ------------------------------------------------------------------ 13 common_password_spray
R = "common_password_spray_by_source"


def spray(users, ip, gap=36 * SEC, wks=None):
    return lambda t, k=0: spread(t, users(k), gap, lambda q, u: r.ad_fail(q, u, ip, wks))


add(pair(R, "outside-address", case(
    "none", "An address on the internet tries one account after another in alphabetical order, ending with an administrator.",
    [WHO, FROM], spray(lambda k: ["abele", "ackermann", "adam", "albers", "alt", "amann", "anders", "administrator"], "203.0.113.29")),
    case("same", "On the day passwords expire, the staff behind the shared address of a branch mistype, all morning.",
         [WHO, FROM, EARLIER], spray(lambda k: [f"filiale12.{x}{k}" for x in "mnopqrs"] + ["filiale12.kasse"], "203.0.113.240"), again(5, 25 * MIN))))
add(pair(R, "inside-desktop", case(
    "same", "A single desktop tries every account of the directory with long pauses, round after round.",
    [WHO, FROM, EARLIER], spray(lambda k: [f"{x}.konto{k}" for x in "abcdefg"] + ["krbtgt"], "10.20.21.90"), again(3, 40 * MIN)),
    case("other", "The gateway of the wireless network passes on wrong passwords of many phones; an admin renewed it at night.",
         [WHO, FROM, EARLIER], spray(lambda k: ["l.benz", "k.dorn", "p.egger", "j.fink", "a.gerl", "m.hoess", "s.igl", "t.jahn"], "10.20.4.250"),
         lambda t, b: [r.privileged_logon(t - 6 * HOUR, "adm.wlan", "SRV-RADIUS1", "10.20.4.250")])))
add(pair(R, "scanner-then-spray", case(
    "other", "A machine that swept the network for open shares now tries names from the directory.",
    [WHO, FROM, EARLIER], spray(lambda k: ["svc_sap", "svc_vmw", "svc_bkp", "svc_mon", "svc_dwh", "svc_ftp", "svc_iis", "svc_admin"], "10.20.22.14"),
    lambda t, b: spread(t - 20 * MIN, block("10.30.5.20", 16), SEC, lambda q, d: r.deny(q, "10.20.22.14", d, 445))),
    case("none", "After a restart the time clocks of a plant sign their users on through one gateway, with old passwords.",
         [WHO, FROM], spray(lambda k: [f"zeiterf.halle{n}" for n in range(1, 9)], "10.20.4.251"))))
add(pair(R, "partner-portal", case(
    "none", "An outside address goes through typical job names of the firm.",
    [WHO, FROM], spray(lambda k: ["einkauf", "vertrieb", "personal", "buchhaltung", "it", "empfang", "lager", "geschaeftsleitung"], "203.0.113.214")),
    case("none", "The trainees of the new year mistype their first passwords behind the address of the training centre.",
         [WHO, FROM], spray(lambda k: [f"azubi26.{n:02d}" for n in range(1, 9)], "203.0.113.250")), dev=True))

# ------------------------------------------------------------------ 14 common_port_scan
R = "common_port_scan"
PORT = "event.dst_endpoint.port"


def ports(src, dst, numbers, gap=2500, sport=51544, proto="tcp"):
    return lambda t, k=0: spread(t, numbers, gap, lambda q, p: r.deny(q, src, dst, p, sport, proto))


ADMIN = [21, 22, 23, 135, 139, 389, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 8080]
add(pair(R, "services-of-a-server", case(
    "none", "A workstation tries the ports of remote access, file sharing and databases on one server.",
    [VALUES], ports("10.10.31.47", "10.30.2.40", ADMIN)),
    case("other", "A client uses file transfer in passive mode; the firewall blocks the agreed port range. It sent a large file before.",
         [VALUES, EARLIER], ports("10.10.31.80", "192.0.2.52", range(50000, 50015), 3500),
         lambda t, b: [r.big_upload(t - 3 * HOUR, "10.10.31.80", "192.0.2.52", 2)])))
add(pair(R, "plant-protocols", case(
    "same", "A contractor's notebook tries the ports of industrial controllers on a gateway, again and again.",
    [VALUES, EARLIER], ports("10.10.32.9", "10.60.1.2", [102, 502, 789, 1089, 1911, 2222, 2404, 4840, 9600, 18245, 20000, 20547, 34962, 44818, 47808]),
    again(4, 20 * MIN)),
    case("none", "A telephone system sends voice to a phone; the agreed even port numbers are blocked.",
         [VALUES, "event.src_endpoint.port"], ports("10.10.33.5", "10.70.4.18", range(16402, 16432, 2), 1500, 16384, "udp"))))
add(pair(R, "after-remote-tools", case(
    "other", "The address swept many machines for remote desktops and now looks at one of them closely.",
    [VALUES, EARLIER], ports("10.10.34.23", "10.30.7.7", [80, 88, 111, 443, 593, 636, 1723, 2049, 2179, 3268, 3389, 5357, 5986, 9389, 47001], 900),
    lambda t, b: spread(t - 13 * MIN, block("10.30.7.1", 17), SEC, lambda q, d: r.deny(q, "10.10.34.23", d, 3389))),
    case("same", "A web server answers clients whose connections the firewall already forgot; its late packets are dropped, all day.",
         [VALUES, "event.src_endpoint.port", EARLIER],
         lambda t, k=0: ports("10.10.35.10", "10.70.9.31", [49160 + (i * 947 + 31 * k) % 16000 for i in range(15)], 3800, 443)(t), again(6, 75 * MIN))))
add(pair(R, "container-host", case(
    "same", "One machine looks for the open interfaces of container and data services on a host, in rounds.",
    [VALUES, EARLIER], ports("10.10.36.4", "10.30.9.14", [2375, 2379, 4243, 5000, 5601, 5984, 6379, 6443, 7001, 8500, 9000, 9200, 10250, 11211, 27017]),
    again(2, 35 * MIN)),
    case("other", "The administration computer uses remote calls; the firewall lets the first port pass and blocks the changing ones.",
         [VALUES, EARLIER], ports("10.10.37.3", "10.30.9.50", range(49664, 49679), 3000),
         lambda t, b: [r.big_upload(t - 7 * HOUR, "10.10.37.3", "192.0.2.9", 3)]), dev=True))

# ------------------------------------------------------------------ 15 common_port_sweep
R = "common_port_sweep"


def sweep(src, targets, port, gap=2500, proto="tcp", sport=52011):
    return lambda t, k=0: spread(t, targets, gap, lambda q, d: r.deny(q, src, d, port, sport, proto))


add(pair(R, "file-sharing", case(
    "none", "A client knocks on the file sharing port of one address after the next.",
    [PORT, VALUES], sweep("10.10.41.66", block("10.30.4.10", 15), 445, 600)),
    case("same", "The clock of a camera asks a list of public time servers that the firewall blocks, every few hours.",
         [PORT, VALUES, EARLIER], sweep("10.10.42.12", [f"192.0.2.{(i * 53) % 250 + 2}" for i in range(15)], 123, 3000, "udp", 123), again(5, 4 * HOUR))))
add(pair(R, "camera-telnet", case(
    "same", "A camera calls the telnet port of random addresses on the internet without pause: it belongs to a botnet.",
    [PORT, VALUES, EARLIER], sweep("10.10.42.77", [f"192.0.2.{(i * 71) % 250 + 3}" for i in range(15)], 23, 500), again(6, 10 * MIN)),
    case("other", "A video call tries the relay servers of its provider; the same machine uploaded the recording before.",
         [PORT, VALUES, EARLIER], sweep("10.10.43.30", block("192.0.2.200", 15), 3478, 1500, "udp", 50040),
         lambda t, b: [r.big_upload(t - 2 * HOUR, "10.10.43.30", "192.0.2.205", 1)])))
add(pair(R, "remote-desktop", case(
    "other", "After looking up closed ports of a server the machine tries remote desktop across all server networks.",
    [PORT, VALUES, EARLIER], sweep("10.10.44.8", [f"10.30.{n}.{h}" for n in (1, 2, 3, 5, 8) for h in (10, 11, 12)], 3389, 900),
    lambda t, b: spread(t - 18 * MIN, ADMIN + [8443], SEC, lambda q, p: r.conn(q, "10.10.44.8", "10.30.1.10", p))),
    case("none", "The network monitor asks the switches of all floors for their state; a new firewall rule blocks it.",
         [PORT, VALUES], sweep("10.10.2.14", [f"10.90.{n}.1" for n in range(1, 16)], 161, 3500, "udp"))))
add(pair(R, "ssh-from-web-server", case(
    "other", "A web server that suddenly sent gigabytes out tries SSH on its neighbours.",
    [PORT, VALUES, EARLIER], sweep("10.10.45.20", block("10.30.6.30", 15), 22, 400),
    lambda t, b: [r.big_upload(t - 45 * MIN, "10.10.45.20", "203.0.113.70", 5)]),
    case("none", "The print server asks all printers for their toner level over a port the firewall does not let pass.",
         [PORT, VALUES], sweep("10.10.2.19", [f"10.91.{n}.20" for n in range(1, 16)], 9100, 3200)), dev=True))

# ------------------------------------------------------------------ 16 common_refused_connection_scan
R = "common_refused_connection_scan"


def refused(src, dst, numbers, gap=2500, proto="tcp", state="REJ", sport=51544):
    return lambda t, k=0: spread(t, numbers, gap, lambda q, p: r.conn(q, src, dst, p, sport, proto, state))


add(pair(R, "web-consoles", case(
    "none", "A client looks for hidden administration pages on every usual web port of a server.",
    [VALUES], refused("10.10.51.15", "10.30.3.9", [81, 591, 2082, 2087, 4848, 7001, 8000, 8008, 8081, 8088, 8443, 8834, 8888, 9090, 10000], 800)),
    case("none", "Someone traces the route to a server; the tool uses rising port numbers.",
         [VALUES], refused("10.10.51.60", "10.30.3.44", range(33434, 33449), 900, "udp", "S0"))))
add(pair(R, "cameras-and-routers", case(
    "same", "One machine tests a device for the ports of cameras and routers, in several rounds.",
    [VALUES, EARLIER], refused("10.10.52.7", "10.95.1.30", [21, 23, 80, 81, 443, 554, 1900, 2323, 5000, 5555, 7547, 8291, 8728, 34567, 37777], 700),
    again(3, 30 * MIN)),
    case("same", "A member of a cluster looks for its partner on the agreed port range after each restart of the partner.",
         [VALUES, EARLIER], refused("10.10.53.21", "10.10.53.22", range(47500, 47515), 2000), again(4, 100 * MIN))))
add(pair(R, "databases", case(
    "other", "After sweeping the network for file shares the machine tries the ports of all database products on one server.",
    [VALUES, EARLIER], refused("10.10.54.33", "10.30.8.8", [1433, 1434, 1521, 1583, 3050, 3306, 5432, 5984, 6379, 7474, 8086, 9042, 9200, 27017, 50000], 1000),
    lambda t, b: spread(t - 15 * MIN, block("10.30.8.1", 16), SEC, lambda q, d: r.deny(q, "10.10.54.33", d, 445))),
    case("other", "A load balancer checks its application ports while the application restarts; the same machine sent a large backup.",
         [VALUES, EARLIER], refused("10.10.55.2", "10.30.8.70", range(31001, 31016), 3000),
         lambda t, b: [r.big_upload(t - 8 * HOUR, "10.10.55.2", "192.0.2.31", 2)])))
add(pair(R, "mail-and-directory", case(
    "none", "A client tests the ports of mail, directory and remote control on a server in quick order.",
    [VALUES], refused("10.10.56.18", "10.30.3.71", [25, 53, 88, 110, 135, 143, 389, 464, 587, 636, 993, 3268, 3389, 5985, 9389], 600)),
    case("same", "A film player looks for its media server on neighbouring ports, every evening hour.",
         [VALUES, EARLIER], refused("10.10.57.40", "10.10.57.5", range(32400, 32415), 1500), again(4, 90 * MIN)), dev=True))

# ------------------------------------------------------------------ 17 common_rapid_account_lifecycle
R = "common_rapid_account_lifecycle"
TARGET = "event.unmapped.target_user.name"


def lifecycle(actor, target, host, ip, apart=6 * MIN):
    """target: a function of k."""
    return lambda t, k=0: [r.account(t - apart, 4720, actor, target(k), host, ip), r.account(t, 4726, actor, target(k), host, ip)]


add(pair(R, "hidden-name", case(
    "none", "An account whose name imitates a computer account exists for a few minutes; a clerk's login made it.",
    [TARGET, WHO], lifecycle("lohn.meyer", lambda k: "DC01$_", "DC01", "10.20.31.8")),
    case("other", "The help desk removes an account with a typing error; it had put the new colleague into a group before.",
         [TARGET, WHO, EARLIER], lifecycle("hd.simon", lambda k: "j.schmitd", "DC01", "10.20.4.81"),
         lambda t, b: [r.group_grant(t - 2 * MIN, "hd.simon", "j.schmidt", "DC01", "10.20.4.81")])))
add(pair(R, "throwaway-admins", case(
    "same", "One login creates administrator-like accounts and removes each after a short use, all afternoon.",
    [TARGET, WHO, EARLIER], lifecycle("praktikum3", lambda k: f"adm-support{k + 4}", "DC02", "10.20.32.17", 9 * MIN), again(4, 30 * MIN)),
    case("none", "The personnel system corrects a wrong staff number at once.",
         [TARGET, WHO], lifecycle("svc_hrsync", lambda k: "ma-004417x", "DC02", "10.20.2.50", 2 * MIN))))
add(pair(R, "after-lsass-dump", case(
    "other", "After a file from the internet and an encoded script the login makes itself a second account and wipes it.",
    [TARGET, WHO, EARLIER], lifecycle("t.gerber", lambda k: "svc_update2", "DC03", "10.20.33.29", 11 * MIN),
    lambda t, b: [r.certutil_download(t - 50 * MIN, "t.gerber", "WS-2907", "10.20.33.29", "http://203.0.113.84/k.dat"),
                  r.encoded_powershell(t - 46 * MIN, "t.gerber", "WS-2907", "10.20.33.29")]),
    case("same", "A test of the identity system makes and removes a trial account every hour.",
         [TARGET, WHO, EARLIER], lifecycle("svc_idmcheck", lambda k: f"idm-selftest-{310 - k}", "DC03", "10.20.2.51", MIN), again(8, HOUR))))
add(pair(R, "copy-of-boss", case(
    "same", "A login makes copies of managers' names with one letter changed and removes them again.",
    [TARGET, WHO, EARLIER], lifecycle("w.kurz", lambda k: ["dr.k1ein", "a.grosz", "b.1ang"][k], "DC04", "10.20.34.3", 14 * MIN), again(2, 50 * MIN)),
    case("other", "An administrator sets up a course account twice because the first had the wrong name; night work came before.",
         [TARGET, WHO, EARLIER], lifecycle("adm.probst", lambda k: "kurs-okt-2025", "DC04", "10.20.4.83"),
         lambda t, b: [r.privileged_logon(t - 4 * HOUR, "adm.probst", "DC04", "10.20.4.83")]), dev=True))

# ------------------------------------------------------------------ 18 dc_mass_vm_delete
R = "dc_mass_vm_delete"


def removes(user, names, ip, gap=12 * SEC, vcenter="vcenter-02"):
    return lambda t, k=0: spread(t, names(k), gap, lambda q, n: r.vm_delete(q, user, n, ip, vcenter))


add(pair(R, "production", case(
    "none", "A login of the marketing team deletes the running business systems.",
    [NAME, WHO], removes("mkt.fischer", lambda k: ["web-shop-prod", "mail-prod", "crm-prod", "dc-prod-02", "erp-db-prod"], "10.20.41.5")),
    case("same", "The build system removes its short-lived machines after each run.",
         [NAME, WHO, EARLIER], removes("svc_cirunner", lambda k: [f"ci-run-{8840 + 5 * k + i}" for i in range(5)], "10.20.2.70"), again(7, 55 * MIN))))
add(pair(R, "backup-machines", case(
    "same", "One login deletes backup and directory machines in several waves.",
    [NAME, WHO, EARLIER], removes("j.riedel", lambda k: [f"backup-proxy{k}{i}" for i in range(4)] + [f"dc-replica{k + 1}"], "10.20.42.12", 5 * SEC),
    again(2, 8 * MIN)),
    case("other", "An administrator clears the machines of a finished course; the evening before they prepared new ones.",
         [NAME, WHO, EARLIER], removes("adm.vogler", lambda k: [f"kurs-linux-tn{i:02d}" for i in range(1, 6)], "10.20.4.91", 15 * SEC),
         lambda t, b: [r.privileged_logon(t - 5 * HOUR, "adm.vogler", "SRV-VC2", "10.20.4.91")])))
add(pair(R, "after-recovery-off", case(
    "other", "The login removed the recovery copies and a log on servers and now deletes the database machines.",
    [NAME, WHO, EARLIER], removes("svc_vmbackup", lambda k: [f"sql-prod-{i}" for i in range(1, 6)], "10.20.43.40", 4 * SEC),
    lambda t, b: [r.shadow_delete(t - 25 * MIN, "svc_vmbackup", "SRV-BK4", "10.20.43.40"),
                  r.log_clear(t - 22 * MIN, "svc_vmbackup", "SRV-BK4", "10.20.43.40", "Security")]),
    case("none", "The desktop pool replaces used desktops by fresh ones.",
         [NAME, WHO], removes("svc_vdipool", lambda k: [f"vdi-office-{i:03d}" for i in (12, 13, 17, 21, 30)], "10.20.2.71", 10 * SEC))))
add(pair(R, "file-servers", case(
    "other", "After an encoded script the login of an engineer deletes the file servers.",
    [NAME, WHO, EARLIER], removes("u.gross", lambda k: [f"fileserver-{x}" for x in ("hr", "legal", "sales", "rnd", "board")], "10.20.44.9", 3 * SEC, "vcenter-05"),
    lambda t, b: [r.encoded_powershell(t - 33 * MIN, "u.gross", "WS-3105", "10.20.44.9")]),
    case("none", "A tester clears the machines of a load test.",
         [NAME, WHO], removes("qa.lind", lambda k: [f"loadtest-gen-{i}" for i in range(1, 6)], "10.20.4.92", vcenter="vcenter-05")), dev=True))

# ------------------------------------------------------------------ 19 ot_netdevice_failed_logon_burst
R = "ot_netdevice_failed_logon_burst"


def switch(device, users, ip, gap=25 * SEC, proto="WBM"):
    return lambda t, k=0: spread(t, users, gap, lambda q, u: r.switch_fail(q, device, u, ip, proto))


add(pair(R, "default-names-on-switch", case(
    "none", "From an office address someone tries the factory accounts of a plant switch.",
    [WHO, FROM], switch("sw-press-04", ["root", "service", "user", "operator", "admin"], "10.50.7.23", 6 * SEC)),
    case("other", "The plant electrician mistypes at a switch; he set a control value outside hours before.",
         [WHO, FROM, EARLIER], switch("sw-press-09", ["e.wimmer"] * 5, "10.60.2.11"),
         lambda t, b: [r.plc_write(t - 6 * HOUR, "plc-press9", "e.wimmer", "10.60.2.11", "ns=2;s=Press9.BeltSpeed", 40)])))
add(pair(R, "all-evening", case(
    "same", "The guest network tries the administrator of a ring switch over and over.",
    [WHO, FROM, EARLIER], switch("sw-ring-02", ["admin"] * 5, "10.99.3.77", 8 * SEC), again(5, 20 * MIN)),
    case("none", "The configuration backup still has the old password of a switch that was exchanged.",
         [WHO, FROM], switch("sw-ring-11", ["cfgbackup"] * 5, "10.60.0.20", 40 * SEC, "SSH"))))
add(pair(R, "after-plc-write", case(
    "other", "The address wrote to a controller at night and swept the plant network; now it tries the switch in front of it.",
    [WHO, FROM, EARLIER], switch("sw-furnace-01", ["admin", "admin", "siemens", "admin", "admin"], "10.60.9.140", 5 * SEC),
    lambda t, b: [r.plc_write(t - 3 * HOUR, "plc-furnace", "anonymous", "10.60.9.140", "ns=2;s=Furnace.TempLimit", 1400)]
    + spread(t - 30 * MIN, block("10.60.1.1", 16), SEC, lambda q, d: r.deny(q, "10.60.9.140", d, 102))),
    case("same", "The network monitor signs on to a switch with an expired password at each round.",
         [WHO, FROM, EARLIER], switch("sw-furnace-08", ["nms-readonly"] * 5, "10.60.0.21", 45 * SEC, "SSH"), again(7, 65 * MIN))))
add(pair(R, "contractor-net", case(
    "none", "From the contractors' network someone guesses names on a switch of the filling line.",
    [WHO, FROM], switch("sw-fill-03", ["admin", "root", "simatic", "engineer", "superuser"], "10.98.4.31", 7 * SEC)),
    case("same", "The asset list service fails at every round on a switch with a new password.",
         [WHO, FROM, EARLIER], switch("sw-fill-06", ["assetlist-ro"] * 5, "10.60.0.22", 35 * SEC, "SSH"), again(3, 2 * HOUR)), dev=True))

# ------------------------------------------------------------------ 20 ot_new_engineering_connection
R = "ot_new_engineering_connection"


def sessions(server, first, last, apart=3 * MIN):
    return lambda t, k=0: [r.opcua_session(t - apart, server, *first), r.opcua_session(t, server, *last)]


add(pair(R, "from-the-office", case(
    "none", "While the operator is connected, an office computer opens a nameless session to the same controller.",
    [WHO, VALUES], sessions("plc-mixer2", ("op.panel2", "10.60.4.12"), ("anonymous", "10.50.9.66"))),
    case("none", "At shift change the second operator station of the line connects while the first is still open.",
         [WHO, VALUES], sessions("plc-dryer5", ("op.panel5a", "10.60.4.50"), ("op.panel5b", "10.60.4.51"), 5 * MIN))))
add(pair(R, "every-quarter-hour", case(
    "same", "A guest network address joins the controller's sessions again and again.",
    [VALUES, EARLIER], sessions("plc-boiler1", ("op.boiler", "10.60.5.10"), ("guest", "10.99.8.21"), 2 * MIN), again(4, 30 * MIN)),
    case("same", "The data collector reads the controller every hour next to the control room.",
         [WHO, VALUES, EARLIER], sessions("plc-chiller3", ("op.chiller", "10.60.5.30"), ("historian", "10.60.0.15"), 4 * MIN), again(6, HOUR))))
add(pair(R, "after-switch-logins", case(
    "other", "The address failed on plant switches and swept controllers before; now it has a session of its own.",
    [VALUES, EARLIER], sessions("plc-pump7", ("op.pump", "10.60.6.7"), ("engineer", "10.98.2.45")),
    lambda t, b: spread(t - 40 * MIN, ["admin"] * 6, 8 * SEC, lambda q, u: r.switch_fail(q, "sw-pump-01", u, "10.98.2.45"))
    + spread(t - 20 * MIN, block("10.60.6.1", 16), SEC, lambda q, d: r.deny(q, "10.98.2.45", d, 4840))),
    case("other", "The engineer of the line joins from the neighbouring station; the planned change last night raised alerts.",
         [WHO, VALUES, EARLIER], sessions("plc-packer4", ("op.packer", "10.60.7.40"), ("eng.reiter", "10.60.7.41"), 6 * MIN),
         lambda t, b: [r.plc_write(t - (5 * 60 + 3 * i) * MIN, "plc-packer4", "eng.reiter", "10.60.7.41", "ns=2;s=Packer4.Recipe", i)
                       for i in range(3)],
         arguable="writes at night from a taken-over station would look the same")))
add(pair(R, "laptop-at-night", case(
    "same", "An address from the office printers' network opens sessions to the controller in several rounds.",
    [WHO, VALUES, EARLIER], sessions("plc-oven6", ("op.oven", "10.60.8.4"), ("test", "10.51.200.9"), MIN), again(2, 25 * MIN)),
    case("none", "The spare control panel is switched on next to the first.",
         [WHO, VALUES], sessions("plc-crane2", ("op.crane2", "10.60.8.60"), ("op.crane2b", "10.60.8.61"), 7 * MIN)), dev=True))
