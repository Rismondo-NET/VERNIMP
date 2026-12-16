-- Only a matched Windows suggestion. Keep the existing observation as
-- evidence instead of copying certificate or service data into requests.
CREATE TABLE device_request_proposals (
    request_id TEXT PRIMARY KEY NOT NULL REFERENCES device_requests(id),
    operation_id TEXT NOT NULL REFERENCES worker_observations(operation_id),
    purpose TEXT NOT NULL CHECK (purpose IN ('renewal', 'adoption')),
    selection TEXT NOT NULL CHECK (length(selection) = 64 AND selection NOT GLOB '*[^0-9a-f]*')
);
