# Windows: Sysmon + Security

> **Status of this recipe.** The configs were linted with the official container images (Vector 0.61.0, Fluent Bit 5.1.5, rsyslog 8.2610.0,
> syslog-ng 4.12.0) and, where Linux-capable, run live on Docker Desktop against a real ws1 listener and the real WS-2 path
> (see the [Verification log](README.md#verification-log)). What was not run is stated below. The committed samples are still adapter
> fixtures / templates, except [windows-application.fluentbit.json](samples/windows-application.fluentbit.json), captured from Fluent Bit 4.2.8 on Windows 11, and the records captured on a runner on 2026-12-25 (below) ([sample provenance](README.md#sample-provenance)). `tools/test_shipping_recipes.py` runs them through WS-2.
> **Windows, run once on 2026-11-05 (Windows 11, Fluent Bit 4.2.8, normal user, Application and System channels only):** the `winevtlog` input exists in the
> Windows build and a modified copy of this config (`Channels Application,System`; the committed file lists `Security`, `System` and Sysmon) ran against a real ws1 listener; the shape Fluent Bit actually emits differed from what the adapter assumed (event data is nested under `EventData`) and the
> adapter was fixed. **NOT run in that first pass:** the `Security` channel (needs an administrator), the Sysmon channel (not installed), Fluent Bit 5.x on Windows (5.1.5 would not start here; it did run on 2026-11-13, below), TLS.
> **Second Windows run, 2026-11-13 (Windows 11 de-DE, Fluent Bit 4.2.8, administrator, Sysmon installed):** the `Security` channel did run (4624, 4625, 4688, 4720 seen) and so did Sysmon (EventIDs 1, 3, 5, 11 seen). It found that Security 4625 (failed logon) was dropped; fixed below. **Fluent Bit 5.1.5 on Windows ran the same day** and produced records with the same keys and the same WS-2 results. Security 4798 (~3,100 records, unmapped) is dropped by a Lua filter in the config (tested on Linux only at that time). Security 4648 is mapped since 2026-11-19 (template-derived test only; the 3 lab records were not re-run). A real DST boundary was read on 2026-12-22 (`System` and `Application` only, see [Time zone and DST](#time-zone-and-dst)). Then still not run: an event inside the repeated autumn hour, a DST boundary on `Security` or Sysmon, TLS, a real Winlogbeat, the 4798 filter on the Windows build.
> **Runner runs, 2026-12-25** (Windows Server 2025, Fluent Bit 4.2.8 and Winlogbeat 8.19.3 OSS, `.github/workflows/windows-samples.yml`): the committed config ran unchanged, `http` output included, against a ws1 listener on the same machine; Security, System and Application records arrived and the 4798 filter dropped its records. The second run also had Sysmon, the optional feature that Windows Server 2025 brings itself: EventIDs 1, 3, 5 and 11 arrived through the same config. Still **not run:** TLS, Winlogbeat 7, a DST switch the machine passed by itself. The records of these two runs, and the 2026-11-13 ones, came from the recipe before `Render_Event_As_XML`; the recipe as it is now ran later the same day ([Time zone and DST](#time-zone-and-dst)).
> See the [Verification log](README.md#verification-log).
>
> **The `[INPUT]` of the committed `fluent-bit-windows.conf` (`Security`, `System`, `Microsoft-Windows-Sysmon/Operational`) ran as written on 2026-11-13** (administrator, Sysmon installed, Fluent Bit 4.2.8 and 5.1.5; the lab wrote to a local file instead of the `http` output). The `[OUTPUT]` section and the Lua 4798 filter first ran as written on Windows on 2026-12-25, on a runner, the second time with the Sysmon channel. `Ignore_Missing_Channels true` is there because a missing channel otherwise stops the whole input.

The example host `192.0.2.10` is a placeholder: see [Reaching ws1 from another host](README.md#reaching-ws1-from-another-host) (published address change + firewall) before pointing a remote shipper at it.

Ingest path: `POST http://<ws1>:8554/v1/ingest?source_type=<type>&format=ndjson` with
`Authorization: Bearer $FENGARDE_INGEST_TOKEN`, optional `X-Fengarde-Shipper` (adapter label, one per sender) and
`X-Fengarde-Source` (device name). See [../ingest-http.md](../ingest-http.md). This port has no TLS; put it behind the proxy in
[../deployment.md](../deployment.md) before leaving a loopback/LAN segment.

| Channel | `source_type` sent | Shipper label | Parser that handles it |
|---|---|---|---|
| `Microsoft-Windows-Sysmon/Operational` | `windows_eventlog` | `fluentbit-winevtlog` | `sysmon` (adapter re-routes by provider/EventID; Sysmon EventIDs 1, 3, 5, 11 on the sniff path) |
| `Security` | `windows_eventlog` | `fluentbit-winevtlog` | `windows_eventlog` (4624 -> 3002, 4688 -> 1002, 4720 -> 3003); EventIDs only the `active_directory` parser maps (4625 failed logon, 4768, 4771) are re-routed by the adapter to `active_directory` (below) |
| `System` | `windows_eventlog` | `fluentbit-winevtlog` | `windows_eventlog`; only EventIDs the parser maps (7045 service installed, 104 log cleared) become events, every other EventID dead-letters as `parser returned None` (in the [counted runs](#records-captured-on-a-runner-2026-12-25) every System record but 7045) |
| `Application` (not in the recipe; run in a copy naming it) | `windows_eventlog` | `fluentbit-winevtlog` | `windows_eventlog`; the events the parser maps come from System, Security or PowerShell channels, so Application records are expected to dead-letter (the committed capture is one) |

Send `source_type=windows_eventlog` for both channels: the adapter only rewrites records whose declared type is in the
windows family (`windows_eventlog`/`sysmon`) and moves Sysmon records to `sysmon` itself. See [../input-adapters.md](../input-adapters.md).

**Security 4625 and the `active_directory` re-route (found 2026-11-13).** The real 4625 arrived as `source_type=windows_eventlog` and dead-lettered (`parser returned None`): `windows_eventlog` does not map it; the `active_directory` parser does, but reads flat `TargetUserName`/`IpAddress`/`WorkstationName`, which only exist after the adapter flattens `EventData`. Both adapters (`fluentbit_winevtlog`, `winlogbeat`) now flatten first, then send EventIDs mapped by `active_directory` and not by `windows_eventlog` (**4625, 4768, 4771**) to `active_directory` (provider `Microsoft-Windows-Security-Auditing` or unnamed). 4624/4634/4647 stay on `windows_eventlog` (both parsers map them). A 4625 is then class 3002 / type 300204, status Failure, with the target user, source IP and workstation, and the common brute-force rules see it. **Security 4798** (user's local group membership enumerated) is the volume source: about 3,100 records in the first read of one lab host, all dead-lettered as unmapped; the committed config drops it with the Lua filter below; it did so on the runner on 2026-12-25. Remove that filter if you add a mapping.

## Fluent Bit (winevtlog)

`Event_Data_As_Map true` is **required**: without it the event data is rendered into `Message`/`StringInserts`, which the
adapter does not parse. Option names were re-read on 2026-11-05 from the vendor docs
(<https://docs.fluentbit.io/manual/data-pipeline/inputs/windows-event-log-winevtlog>) and confirmed against `fluent-bit -i winevtlog --help` of the 4.2.8 Windows build.

What the 2026-11-05 run (Windows 11, official `fluent-bit-4.2.8-win64.zip`, normal user, `Application,System`, output to a local ws1 `HttpJsonCollector`) showed:

- **The input exists** in the Windows build (`winevtlog`, also `winlog`); 2,640 records were accepted by ws1 (HTTP 200) and went through `adapt_record` -> `resolve` -> `normalize_one` without an exception.
- **`Event_Data_As_Map` behaves as documented:** `event_template_cache_size` defaults to 256; setting it to 0 with the map on stops the input (`event_template_cache_size must be greater than zero when event_data_as_map is enabled`).
- **The record shape is NOT flat.** Every record carries the system fields at the top level (`ProviderName`, `ProviderGuid`, `Qualifiers`, `EventID`, `Version`, `Level`, `Task`, `Opcode`, `Keywords`,
  `TimeCreated`, `EventRecordID`, `ActivityID`, `RelatedActivityID`, `ProcessID`, `ThreadID`, `Channel`, `Computer`, `UserID`, `Message`, `StringInserts`), and 1,544 of 2,640 also carry the named event data
  as a nested `EventData` map (the other 1,096 come from providers whose template could not be resolved, e.g. Service Control Manager 7045 or Security-SPP: `StringInserts` only). The adapter now flattens
  `EventData` into the top level (system keys win on a collision); before the fix the parsers saw none of the event-data fields.
- `TimeCreated` is rendered in the machine's local time with an offset (`2026-08-11 21:21:44 +0100`), and **that offset is wrong across DST** (second review, 2026-11-06): the committed capture (EventRecordID 61384) prints `+0100`,
  but the host's own event log has the same event at `2026-08-11T21:21:44+02:00` (W. Europe Standard Time, summer time). Fluent Bit prints the *current* UTC offset, not the one in force at the event time, so the wall clock
  is right and the offset is not. By default the adapter trusts the printed offset, so an event read after a DST switch that happened before it is dated one hour off (the capture lands at 20:21:44Z; the truth is 19:21:44Z). See
  [Time zone and DST](#time-zone-and-dst) for the opt-in fix. `Message` is localized (de-DE here) and some non-ASCII
  characters arrive mangled (`UserID` `NT-AUTORIT<U+E0C4>T\SYSTEM`); the parsers do not read those fields.
- **Result through WS-2:** all 2,640 records route to `windows_eventlog`; 2,638 dead-letter (`parser returned None`, EventIDs the parser does not map) and 2 (System 7045, "service installed") became class 1002 but with
  `Service installed: ? -> ? (by ?)`, because that provider arrives without an `EventData` map and the service name/path exist only in `StringInserts`. The parser now reads System 7045 `StringInserts` positionally (name, path, type, start type, account); a named field still wins. Regression test: `parsers/test_recall_events.py`.
- **A missing channel stops the whole input** (`cannot subscribe 'Microsoft-Windows-Sysmon/Operational' (15007)`, `failed to open and no subscribed channels`) unless `Ignore_Missing_Channels true`, which the config now sets so a host
  without Sysmon still ships the other channels.
- `Read_Existing_Events true` (used only for the test; the recipe tails) produced a first batch over ws1's default 1 MiB body cap: ws1 counted `body_over_cap` and Fluent Bit logged `could not flush records (http_do=-1)`.
  If you backfill, raise `INGEST_HTTP_MAX_BODY_BYTES`.
- **Not run in this first pass (superseded by the 2026-11-13 run, see the Verification log):** the `Security` channel needs an administrator, so no 4624/4625/4688 record was seen here; no Sysmon record either. Fluent Bit 5.1.5 (win64 zip) exited immediately on this machine
  (`socketpair: No error` / `pipe: No error`, even for `--version`) while 4.2.8 ran; the cause was not determined. The same 5.1.5 zip ran on 2026-11-13, so the failure was not reproducible there.

### Time zone and DST

**With the recipe below, nothing to set (since 2026-12-25).** Fluent Bit prints an event's local time with the UTC offset in force when it *reads*, so a record from the other side of a clock change is dated wrong. With `Render_Event_As_XML` it also hands over the event's own XML,
which holds the time in UTC as Windows stores it. `windows_utc.lua` reads the time and the system fields from that XML, writes them under their usual names and drops the XML. ws2 takes a UTC `TimeCreated` as it is; `FENGARDE_WINEVTLOG_TZ` does not touch it.

Measured on a runner in `Europe/Berlin` with the clock set by hand to four instants around the switch of 2026-10-25 01:00Z, twice into the repeated hour. Read: every record of `Security`, `System`, Sysmon and `Application` that Windows dates to 24 to 26 October, 221 in all, by Fluent Bit 4.2.8 and by 5.1.3 (same result), compared with the time Windows returns for its `EventRecordID`:

| Recipe | Read | `FENGARDE_WINEVTLOG_TZ` unset | `FENGARDE_WINEVTLOG_TZ` = `Europe/Berlin` |
|---|---|---|---|
| as below | live | 221 exact | 221 exact |
| as below | afterwards | 221 exact | 221 exact |
| before 2026-12-25 | live | 220 exact, 1 an hour late | 195 exact, 26 an hour early |
| before 2026-12-25 | afterwards | 185 exact, 36 an hour late | 195 exact, 26 an hour early |

"Exact" means to the millisecond for the recipe below and to the second for the old one, which has no fractions. The one late record of a live read was written just before the clock moved and read just after. The last column of the two old rows was counted with the ws2 of that day, which always took the first pass of the repeated hour; what it does now is said further down. Counts: [per channel](verification/windows-utc-clock-counts-2026-12-25.csv); the four marked events: [windows-utc-clock-stamps-2026-12-25.csv](verification/windows-utc-clock-stamps-2026-12-25.csv), replayed by `test_adapters.py`.

**If you already ship with the older recipe:** replace `fluent-bit-windows.conf`, put `windows_utc.lua` next to it, restart Fluent Bit. ws2 needs no change, and `FENGARDE_WINEVTLOG_TZ` can stay for hosts that still run the old file; those records are still read. What else changes: of 462 records shipped both ways in the same run, 442 gave the same FENGARDE event apart from the added milliseconds and 20 gave none either way, a record weighed 1,975 bytes on average instead of 1,986
(2,948 if the XML were sent along), and `UserID` is now the SID instead of the account name, which no parser reads. Whole numbers above 2^53 in the event data lose their last digits in Fluent Bit's Lua. An event whose XML cannot be read keeps the shape Fluent Bit gave it and dead-letters in ws2.

**The older recipe, or any config without `Render_Event_As_XML`:**

Set `FENGARDE_WINEVTLOG_TZ` on **ws2** (the normalizer, not the Windows host) to the IANA zone of the Windows host, e.g. `Europe/Berlin`. The `fluentbit-winevtlog` adapter then ignores the printed offset, except in the repeated autumn hour (below), and interprets the printed wall-clock
time in that zone with the correct DST for that date (the capture then yields `2026-08-11T19:21:44Z`; unset it yields `20:21:44Z`; regression-tested). Unset (the default) keeps the old behaviour. The variable is read at call time; an
invalid or unknown zone name is ignored with one warning in the ws2 log (`is tzdata installed?`) and never stops processing. It applies to the `winevtlog` adapter only, never to Winlogbeat.

Trade-offs: it is one zone for **all** `fluentbit-winevtlog` senders reaching that ws2 (hosts in other zones need their own ws2 or Winlogbeat); a wall-clock time in the repeated autumn hour means two times, and the printed offset chooses: right when the
record is read live, a guess when it is read afterwards; the zone database must exist in the ws2 image (`zoneinfo` worked in the shipped `python:3.12-slim` image; a slimmer base without `tzdata` would hit the ignore-with-warning path). Where DST accuracy matters, prefer
**Winlogbeat**, which emits UTC timestamps (no recipe config shipped; see below).

**Measured at a real DST boundary (2026-12-22).** One Windows host in `Europe/Berlin`, Fluent Bit 4.2.8, not elevated, `winevtlog` on `System` and `Application`, limited by `Event_Query` to 2026-10-24..26 UTC, so it spans the switch of 2026-10-25 01:00Z; read in winter time. The truth for each record is the UTC time the Windows event API gives for its `EventRecordID`. There were 436 distinct records, 50 before the switch and 386 after, and **every one printed `+0100`**. Through the adapter from `main` at `1079e1f4`:

| `FENGARDE_WINEVTLOG_TZ` | 50 records before the switch | 386 records after it |
|---|---|---|
| unset | 3600 s late | exact |
| `Europe/Berlin` | exact | exact |

With no tzdata installed the setting was ignored with one warning, as described above. **Not covered:** an event inside the repeated autumn hour (this log had none; the nearest records are 21 h 23 min before the switch and, at 02:53:44Z, about 1 h 54 min after it), the `Security` and Sysmon channels, and Winlogbeat. Fluent Bit 5.1.5 did not start on this host in this run (`socketpair: No error`, as on 2026-11-05; it ran on 2026-11-13), so only 4.2.8 was measured. The records stay private and are not in the repository.

**Replayed in the gate (2026-12-25).** On a runner in `Europe/Berlin` the clock was set by hand (time services stopped) to four instants around the switch of 2026-10-25 01:00Z, one event was written at each, and Fluent Bit 4.2.8 read them live and again afterwards. Printed and true times: [windows-dst-2026-12-25.csv](verification/windows-dst-2026-12-25.csv), replayed by `test_adapters.py`.
Read **live**, each record carried the offset in force, so with the setting unset all four were exact. Read **afterwards**, the two from summer time were an hour late with it unset. With `Europe/Berlin` set, all four read live are exact since 2027-01-01 (before, ws2 dated the second pass of the repeated hour an hour early). Read afterwards, both passes print `2026-10-25 02:30:00 +0100`, so one of them must be wrong: now the first is dated an hour **late**, unless ws1 received it before that time; the other three are exact.
This is a replay of real stamps through today's ws2, not a new run on Windows. The cure for the rest is the recipe that sends UTC.

The `http` output half (`Format json_lines`, `Header`, `Json_Date_Key false`, bearer header) is the same output block run live in the Docker/journald/n8n recipes: ws1 accepted the records.

```ini fluent-bit-windows.conf
# Fluent Bit (Windows) -> FENGARDE HTTP ingest. Without Render_Event_As_XML the [INPUT] section (Security, System, Sysmon) RAN as written on 2026-11-13 (Windows 11, administrator, Sysmon installed, Fluent Bit 4.2.8 and 5.1.5): real Security 4624/4625/4688/4720 and Sysmon 1/3/5/11 records were read.
# The whole file as it is now, with windows_utc.lua, ran unchanged on 2026-12-25 (Windows Server 2025 runner, Fluent Bit 4.2.8, Sysmon from the Windows optional feature, ws1 on the same machine, no TLS). System is chatty: expect most of its records to dead-letter as unmapped EventIDs.
# WARNING: Authorization: Bearer goes over plain http:// -- cleartext on the wire; use the TLS front from docs/guides/deployment.md or keep it on a trusted segment.
[SERVICE]
    Flush        5

[INPUT]
    Name                 winevtlog
    Channels             Security,System,Microsoft-Windows-Sysmon/Operational
    Interval_Sec         1
    Event_Data_As_Map    true
    # The XML is the only place where Fluent Bit gives the time in UTC; the filter below reads it and drops the XML.
    Render_Event_As_XML  true
    # A channel that does not exist (Sysmon not installed) otherwise fails the WHOLE input at start (error 15007), shipping nothing.
    Ignore_Missing_Channels true

# windows_utc.lua must lie next to this file; without it Fluent Bit does not start.
[FILTER]
    Name    lua
    Match   *
    script  windows_utc.lua
    call    to_utc

# Security 4798 ("local group membership enumerated") is ~3,000 records on an ordinary desktop and no parser maps it. Dropped here so it never reaches ws1.
# The grep filter does NOT work for this: EventID arrives as an integer and `Exclude EventID ^4798$` matched nothing (tested). Lua does.
[FILTER]
    Name    lua
    Match   *
    call    drop_noise
    code    function drop_noise(tag, ts, rec) if tonumber(rec["EventID"]) == 4798 then return -1, ts, rec end return 0, ts, rec end

[OUTPUT]
    Name             http
    Match            *
    Host             192.0.2.10
    Port             8554
    URI              /v1/ingest?source_type=windows_eventlog&format=ndjson
    Format           json_lines
    Json_Date_Key    false
    Header           Authorization Bearer ${FENGARDE_INGEST_TOKEN}
    Header           X-Fengarde-Shipper fluentbit-winevtlog
    Header           X-Fengarde-Source ${COMPUTERNAME}
```

Save this next to it; the first filter needs it:

```lua windows_utc.lua
-- Render_Event_As_XML puts the event's own XML into "System" and leaves out the flat fields. This writes those fields back
-- under their usual names, with TimeCreated in UTC as Windows stores it, and drops the XML. Without that option Fluent Bit
-- prints local time with the offset in force when it READS, so records from the other side of a clock change are wrong.
local entities = { lt = "<", gt = ">", quot = '"', apos = "'", amp = "&" }
local function plain(s) return (s:gsub("&(%a+);", entities)) end

function to_utc(tag, ts, record)
  local xml = record["System"]
  local head = type(xml) == "string" and xml:match("<System>(.-)</System>")
  if not head then return 0, ts, record end
  local function text(name) return plain(head:match("<" .. name .. ">([^<]*)<") or "") end
  local function attr(element, name)
    local _, value = (head:match("<" .. element .. "(%s[^<]*)") or ""):match("%s" .. name .. "=(['\"])(.-)%1")
    return plain(value or "")
  end
  local id = tonumber(head:match("<EventID[^<>]*>(%d+)<"))
  local second, fraction = attr("TimeCreated", "SystemTime"):match("^(%d+%-%d+%-%d+T%d+:%d+:%d+)%.?(%d*)Z$")
  if not id or not second then return 0, ts, record end

  record["System"] = nil
  record["ProviderName"] = attr("Provider", "Name")
  record["ProviderGuid"] = attr("Provider", "Guid"):upper()
  record["Qualifiers"] = tonumber(attr("EventID", "Qualifiers")) or ""
  record["EventID"] = id
  for _, name in ipairs({ "Version", "Level", "Task", "Opcode", "EventRecordID" }) do record[name] = tonumber(text(name)) or 0 end
  record["Keywords"] = text("Keywords")
  record["TimeCreated"] = second .. "." .. (fraction .. "000"):sub(1, 3) .. "Z"
  record["ActivityID"] = attr("Correlation", "ActivityID"):upper()
  record["RelatedActivityID"] = attr("Correlation", "RelatedActivityID"):upper()
  record["ProcessID"] = tonumber(attr("Execution", "ProcessID")) or 0
  record["ThreadID"] = tonumber(attr("Execution", "ThreadID")) or 0
  record["Channel"] = text("Channel")
  record["Computer"] = text("Computer")
  record["UserID"] = attr("Security", "UserID")
  return 2, ts, record
end
```

Samples checked: [real record, Fluent Bit 4.2.8 on Windows 11, Application channel](samples/windows-application.fluentbit.json) (captured on Windows 11 with Fluent Bit 4.2.8 on 2026-11-05, Application channel,
Computer name scrubbed; Windows Error Reporting 1001) -> resolves to `windows_eventlog`, `EventData` flattened, and yields no event because EventID 1001 is not mapped, which is the honest result (it proves the shape and the
adapter flattening, **not** that Security 4624 or Sysmon records parse); [Sysmon 1, hand transcription of a third-party published output, not byte-verified](samples/windows-sysmon.fluentbit.json) (fluent-bit 2.0.6, ClickHouse post, 2023-01-17;
hand-transcribed, no capture file stored) -> `sysmon`, **but with no field mapping**: that 2023 output predates `Event_Data_As_Map`, so there is no `EventData` and the event reads `Process created: ? (by ?)` (the test asserts this limit
explicitly); [Sysmon 1 in the nested-`EventData` shape, **template-derived from Sysmon event 1 field names, not a capture**](samples/windows-sysmon-eventdata.fluentbit.json) (envelope and `EventData` nesting follow the verified Windows 11
Application capture; values invented) -> `sysmon`, with image, command line, user, parent image and pid asserted in `tools/test_shipping_recipes.py` (this proves the adapter and parser handle that shape, **not** that a real Sysmon
install emits it); [Security 4624, template-derived](samples/windows-security.fluentbit.json) -> `windows_eventlog`; [Security 4625, template-derived](samples/windows-4625.fluentbit.json) -> `active_directory`: the EventData key set (TargetUserName, TargetDomainName, Status, SubStatus, FailureReason, LogonType, IpAddress, IpPort, WorkstationName, AuthenticationPackageName) was observed in the 2026-11-13 lab run, but every value here is invented and the record was rebuilt, not stored, so it is not a capture. The test asserts class 3002 / type 300204, actor, source IP, Failure, and the per-IP and per-account brute-force rules tripping on a burst of ten.

## Records captured on a runner (2026-12-25)

Windows Server 2025 runner, events made for the purpose (failed and successful network logons of a local test account, a service installed, a `Spooler` stop and start, an application log entry). Runner name, administrator account, machine SID and correlation and agent ids are replaced; the explanatory paragraphs at the end of the logon and process messages are cut, except in the two UTC samples of 4625 and 4688.
Fluent Bit: [4624](samples/windows-4624.fluentbit-capture.json) and [4688](samples/windows-4688.fluentbit-capture.json) -> `windows_eventlog`, [4625](samples/windows-4625.fluentbit-capture.json) -> `active_directory`, [System 7045](samples/windows-7045.fluentbit-capture.json) -> `windows_eventlog`.
Sysmon, Fluent Bit, second run: [1 process created](samples/windows-sysmon-1.fluentbit-capture.json), [3 network connection](samples/windows-sysmon-3.fluentbit-capture.json), [5 process ended](samples/windows-sysmon-5.fluentbit-capture.json), [11 file created](samples/windows-sysmon-11.fluentbit-capture.json) -> `sysmon`. This was the Sysmon that Windows Server 2025 ships as an optional feature (schema 4.91), switched on without a download and set to log every network connection and file creation; it is not the separate Sysinternals download. The runner's internal address and DNS name are replaced too.
How many records of each EventID reached which parser: [first run](verification/windows-runner-2026-12-25-aggregate.csv), [second run](verification/windows-runner-sysmon-2026-12-25-aggregate.csv). The gate compares both with today's code and with the channel table above.
With `windows_utc.lua`, time in UTC: [4688](samples/windows-4688.fluentbit-utc-capture.json) -> `windows_eventlog`, [4625](samples/windows-4625.fluentbit-utc-capture.json) -> `active_directory`, [Sysmon 1](samples/windows-sysmon-1.fluentbit-utc-capture.json) -> `sysmon`; [counts](verification/windows-runner-utc-2026-12-25-aggregate.csv).
Winlogbeat: [4624](samples/windows-4624.winlogbeat-capture.json) and [4688](samples/windows-4688.winlogbeat-capture.json) -> `windows_eventlog`, [4625](samples/windows-4625.winlogbeat-capture.json) -> `active_directory`.
Found: a boot-time Winlogbeat record carries `-` as workstation or account name, and `windows_eventlog` took it for a host or user. It now reads `-` as no value. A real Sysmon 3 carries `-` as destination host name, and `sysmon` did the same; fixed too. Winlogbeat 8.19.3 also labelled the logon records with the task `Process Creation`; FENGARDE does not read that field.

## Vector

**No Vector recipe is shipped for Windows.** Vector's Windows event-log source output shape is not covered by any FENGARDE
adapter and no sample of it exists in this repo; writing a config plus a remap to the parser's key names would present an
invented shape as supported. If you need it, remap Vector's output to the `windows_eventlog` key convention (`EventID`,
`TimeCreated`, `Computer`, ...) and send with `source_type=windows_eventlog`; that is untested.

## Winlogbeat (adapter exists, no config shipped)

The `winlogbeat` adapter handles the ECS `winlog.*` shape. Winlogbeat has no HTTP output, so a relay is needed (not provided).
Samples (template-derived from Elastic's exported-fields catalog): [4688](samples/windows-4688.winlogbeat.json) and
[4624](samples/windows-4624.winlogbeat.json), both -> `windows_eventlog`, label `winlogbeat`. The same 4625/4768/4771 -> `active_directory` re-route applies (tested with the captured 4625 above). Winlogbeat 8.19.3 wrote no `winlog.time_created`: the adapter dates its records from `@timestamp`.

## Not covered

- PowerShell/other channels beyond what `windows_eventlog` and `sysmon` map (unmapped EventIDs dead-letter).
- Sysmon EventID 10 without `source_type=sysmon` in a record that names no provider (the content sniff omits it; a record with
  the provider `Microsoft-Windows-Sysmon` is routed to `sysmon` by the adapter).
- Mixing shapes under one `X-Fengarde-Shipper` label in a batch: the label is per request; mismatched shapes dead-letter.
- Vector on Windows (above); remote collection (`remote.*` options); TLS.
- Sysmon from the separate Sysinternals download: seen on 2026-11-13 (private host data, not stored); the committed Sysmon captures come from the version built into Windows Server 2025. Sysmon EventIDs other than 1, 3, 5 and 11 were not captured. 4798 is unmapped (above).
- Event data of other providers that arrive without an `EventData` map (`StringInserts` only): only System 7045 is read positionally.
