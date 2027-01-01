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
