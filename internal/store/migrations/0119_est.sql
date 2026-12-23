-- EST profiles are SCEP profiles that speak another protocol. The protocol is
-- part of the policy; a profile without one speaks SCEP. An enrollment secret of
-- an EST profile may authorize a limited number of requests instead of one. The
-- uses are the requests that name the challenge, and used_ms is set with the last.
ALTER TABLE scep_challenges ADD COLUMN max_uses INTEGER NOT NULL DEFAULT 1 CHECK(max_uses BETWEEN 1 AND 1000);
-- The SHA-256 of an Intune challenge tells a repeated request from a new one.
ALTER TABLE scep_requests ADD COLUMN challenge_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX scep_requests_challenge ON scep_requests(profile_id,challenge_hash);
