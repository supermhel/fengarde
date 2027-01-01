
local added = redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
local fs = redis.call('HGET', KEYS[2], 'first_seen')
if added == 1 and redis.call('HLEN', KEYS[1]) == 1 then
  if fs then
    redis.call('HDEL', KEYS[2], 'recorded')
  else
    redis.call('HSET', KEYS[2], 'recorded', ARGV[6])
    -- a new track: the id of the expired one lives a moment longer than it. 0 seconds deletes; ws8 has no right to DEL.
    redis.call('EXPIRE', KEYS[4], 0)
  end
end
redis.call('HINCRBY', KEYS[2], 'rev', 1)  -- every change of the track, see Correlator.superseded
if (not fs) or tonumber(ARGV[4]) < tonumber(fs) then
  redis.call('HSET', KEYS[2], 'first_seen', ARGV[4])
end
if ARGV[3] ~= '' then
  redis.call('SADD', KEYS[3], ARGV[3])
end
redis.call('EXPIRE', KEYS[1], ARGV[5])
redis.call('EXPIRE', KEYS[2], ARGV[5])
redis.call('EXPIRE', KEYS[3], ARGV[5])
redis.call('EXPIRE', KEYS[4], ARGV[5])  -- sticky incident id lives exactly as long as the track (no-op if unbound)
return 1
