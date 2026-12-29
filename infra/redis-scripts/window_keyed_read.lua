
local tags = redis.call('ZRANGE', KEYS[1], 0, tonumber(ARGV[1]) - 1)
local out = {redis.call('ZCARD', KEYS[1])}
if #tags > 0 then
  local ms = redis.call('HMGET', KEYS[2], unpack(tags))
  for i = 1, #ms do
    if ms[i] then out[#out + 1] = ms[i] end
  end
end
return out
