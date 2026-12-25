-- The certificate of a SCEP registration authority was not counted when it was
-- issued, so the revocation list of a former CA certificate could end before it.
-- Each such certificate names the list of the generation that signed it.
UPDATE issuing_ca_generations AS g SET last_leaf_expiry_ms=ra.until_ms,
  serve_until_ms=CASE WHEN g.active=0 THEN MAX(COALESCE(g.serve_until_ms,0),
    ra.until_ms+86400000*(SELECT COALESCE(json_extract(i.policy,'$.crlValidityDays'),7) FROM issuing_ca_profiles i WHERE i.ca_profile_id=g.ca_profile_id)) END
FROM (SELECT n.id,MAX(c.not_after_ms) AS until_ms
  FROM scep_credentials c JOIN scep_profiles p ON p.id=c.profile_id JOIN issuing_ca_generations n ON n.ca_profile_id=p.ca_id
  WHERE c.kind='ra' AND n.crl_url<>'' AND instr(c.cert_der,CAST(n.crl_url AS BLOB))>0 GROUP BY n.id) AS ra
WHERE ra.id=g.id AND ra.until_ms>COALESCE(g.last_leaf_expiry_ms,0);
