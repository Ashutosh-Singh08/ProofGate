-- Release a dedup slot, but only when the caller still owns it.
--
-- KEYS[1] = dedup key
-- ARGV[1] = job id that owns the slot
-- Returns 1 when the key was removed, 0 when a newer job has taken over.

local owner = redis.call('HGET', KEYS[1], 'job_id')
if owner == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
