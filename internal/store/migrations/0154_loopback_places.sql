-- A website on a loopback address answers only the computer itself. An address
-- that was saved for its live check showed what another website serves, so it
-- goes, also from a delivery that has not ended, and with it what that check
-- proved. Later nobody could take it away.
UPDATE bindings SET endpoints='[]'
WHERE kind='iis' AND (json_extract(params,'$.ip') LIKE '127.%' OR json_extract(params,'$.ip')='::1');
UPDATE deployment_bindings SET endpoints='[]',state=CASE state WHEN 'verified' THEN 'bound' ELSE state END
WHERE kind='iis' AND (json_extract(params,'$.ip') LIKE '127.%' OR json_extract(params,'$.ip')='::1')
  AND deployment_id IN (SELECT id FROM deployments WHERE state NOT IN ('succeeded','rolled_back','superseded'));
