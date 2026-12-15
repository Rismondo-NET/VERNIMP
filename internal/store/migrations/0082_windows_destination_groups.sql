-- Only new Windows tray suggestions. No existing host joins a group.
CREATE TABLE windows_destination_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK(length(name) BETWEEN 1 AND 64),
  choice TEXT NOT NULL CHECK(choice IN ('admin','host'))
);
ALTER TABLE worker_hosts ADD COLUMN destination_group_id TEXT REFERENCES windows_destination_groups(id);
CREATE INDEX worker_hosts_destination_group ON worker_hosts(destination_group_id) WHERE destination_group_id IS NOT NULL;
