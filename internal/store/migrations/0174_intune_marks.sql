-- One row for each device identity profile. mark is the random text that only
-- the intended Intune profile puts before the device ID. The rest is what the
-- last readings of the Intune profiles proved. It decides only for a profile
-- without a list of device IDs. covered says that no reading since before a
-- device could know the mark had a gap or a finding, exposed that a device may
-- know it, and lost is final for this mark. asking says that the assignments of
-- the pinned Intune profile changed to assigned and nobody accepted that yet.
-- reading is set before Intune is asked and ends with the answer.
CREATE TABLE scep_device_proofs (
  profile_id TEXT PRIMARY KEY REFERENCES scep_profiles(id),
  mark TEXT NOT NULL CHECK(length(mark)=26),
  covered INTEGER NOT NULL DEFAULT 0 CHECK(covered IN (0,1)),
  exposed INTEGER NOT NULL DEFAULT 0 CHECK(exposed IN (0,1)),
  gap INTEGER NOT NULL DEFAULT 0 CHECK(gap IN (0,1)),
  pinned TEXT NOT NULL DEFAULT 'null' CHECK(json_valid(pinned)),
  asking INTEGER NOT NULL DEFAULT 0 CHECK(asking IN (0,1)),
  assigned TEXT NOT NULL DEFAULT '',
  others TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(others)),
  reading INTEGER NOT NULL DEFAULT 0 CHECK(reading IN (0,1)),
  read_ms INTEGER NOT NULL DEFAULT 0,
  tried_ms INTEGER NOT NULL DEFAULT 0,
  problem TEXT NOT NULL DEFAULT 'unread',
  about TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  lost TEXT NOT NULL DEFAULT ''
);
-- signed_mark is the hash of the mark that a certificate without a list was
-- signed under. released_ms is when a device first got it. Before that, the
-- decision is checked again. Requests from before this version have no mark.
ALTER TABLE scep_requests ADD COLUMN signed_mark TEXT NOT NULL DEFAULT '';
ALTER TABLE scep_requests ADD COLUMN released_ms INTEGER;
