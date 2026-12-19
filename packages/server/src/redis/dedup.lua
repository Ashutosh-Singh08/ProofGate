-- Suppress a queued PR scan when a newer commit arrives for the same PR.
--
-- KEYS[1] = dedup key (`pg:dedup:repo:<repoId>:pr:<prNumber>`)
-- ARGV[1] = new job id
-- ARGV[2] = new commit sha
-- ARGV[3] = new scan id
-- ARGV[4] = ttl in milliseconds
--
-- Returns { status, previousJobId, previousScanId, previousCommitSha } where
-- status is one of:
--   fresh      nothing was queued for this PR; the new slot is written
--   duplicate  the same commit is already queued; the slot is left untouched
--              so the queued job keeps owning it
--   superseded a different commit is queued; the new slot replaces it and the
--              caller must cancel `previousJobId`

local previous = redis.call('HMGET', KEYS[1], 'job_id', 'commit_sha', 'scan_id')
local previous_job = previous[1]
local previous_commit = previous[2]
local previous_scan = previous[3]

if previous_job and previous_commit == ARGV[2] then
  return { 'duplicate', previous_job, previous_scan or '', previous_commit }
end

redis.call('HSET', KEYS[1], 'job_id', ARGV[1], 'commit_sha', ARGV[2], 'scan_id', ARGV[3])
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[4]))

if not previous_job then
  return { 'fresh', '', '', '' }
end

return { 'superseded', previous_job, previous_scan or '', previous_commit or '' }
