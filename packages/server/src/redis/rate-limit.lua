-- Sliding-window rate limiter (sorted set of hit timestamps).
--
-- KEYS[1] = window key
-- ARGV[1] = now (ms)
-- ARGV[2] = window size (ms)
-- ARGV[3] = limit
-- ARGV[4] = unique member for this hit
--
-- Returns { allowed, remaining, resetMs, used }.

local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)

local used = redis.call('ZCARD', KEYS[1])
if used >= limit then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  local reset = window
  if oldest[2] ~= nil then
    reset = math.max(0, (tonumber(oldest[2]) + window) - now)
  end
  return { 0, 0, reset, used }
end

redis.call('ZADD', KEYS[1], now, member)
redis.call('PEXPIRE', KEYS[1], window)

return { 1, limit - used - 1, window, used + 1 }
