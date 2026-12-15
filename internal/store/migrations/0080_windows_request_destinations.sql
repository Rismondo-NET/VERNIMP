-- Only suggestions on new requests. Pending requests and delivery rights stay intact.
ALTER TABLE access_policy ADD COLUMN windows_destinations_disabled INTEGER NOT NULL DEFAULT 1
  CHECK(windows_destinations_disabled IN (0,1));
ALTER TABLE worker_hosts ADD COLUMN request_destination_choice TEXT NOT NULL DEFAULT 'inherit'
  CHECK(request_destination_choice IN ('inherit','admin','host'));

-- The agent reads the latest request for this host at each poll. The
-- partial pending index cannot answer queries that include decisions.
CREATE INDEX device_requests_by_host ON device_requests(host_id);
