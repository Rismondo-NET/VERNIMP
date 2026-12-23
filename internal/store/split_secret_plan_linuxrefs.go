package store

// Linux PKCS#12 passwords are bound to the worker host, not the connection,
// deployment, job or operation ID. Inspect binding metadata inside SQLite and
// return only the reference and owner, never the JSON documents. A delivery is
// history: its consumer may be removed or moved to another connection since, and
// its host deleted. The password itself then names the host it was stored for.
const splitLinuxSecretRefs = `WITH docs(host,layout,kind,doc) AS (
	SELECT h.id,'params',b.kind,b.params FROM main.bindings b
	LEFT JOIN main.consumers c ON c.id=b.consumer_id AND c.connection_profile_id=b.connection_profile_id
	LEFT JOIN main.worker_hosts h ON h.connection_id=c.connection_profile_id
	UNION ALL SELECT s.object_id,'params',b.kind,b.params FROM main.deployment_bindings b
	LEFT JOIN main.secrets s ON s.id=json_extract(b.params,'$.password_secret_id')
	UNION ALL SELECT host_id,'operation',NULL,operation FROM main.worker_operations
	UNION ALL SELECT h.id,t.kind,NULL,j.value FROM main.jobs t JOIN json_each(t.params) j
	LEFT JOIN main.worker_hosts h ON t.subject_type='worker_host' AND h.id=t.subject_id
		AND (h.connection_id=json_extract(t.params,'$.connection') OR h.deleted_ms IS NOT NULL) AND j.type='text'
		AND json_type(t.params,'$.connection')='text'
		AND ((t.kind='preflight_binding' AND j.key='binding') OR (t.kind='inspect_host' AND j.key='bindings'))
		AND NOT EXISTS(SELECT 1 FROM json_each(t.params) GROUP BY key HAVING count(*)>1)
	WHERE t.kind IN ('preflight_binding','inspect_host') AND j.key IN ('binding','bindings')
), passwords(sid,host,kind) AS (
	SELECT CASE WHEN p.type='text' AND NOT EXISTS(
			SELECT 1 FROM json_tree(d.doc) WHERE lower(key) IN ('password_secret_id','kind','params','binding','bindings')
			GROUP BY lower(fullkey) HAVING count(*)>1 OR key<>lower(key)) THEN p.atom END,d.host,
		CASE WHEN d.layout='params' AND p.path='$' THEN d.kind
		WHEN d.layout='preflight_binding' AND p.path='$.params' THEN json_extract(d.doc,'$.kind')
		WHEN d.layout='operation' AND p.path='$.binding.params' THEN json_extract(d.doc,'$.binding.kind')
		WHEN (d.layout='inspect_host' AND p.path='$['||CAST(substr(p.path,length('$[')+1) AS INTEGER)||'].params')
			OR (d.layout='operation' AND p.path='$.bindings['||CAST(substr(p.path,length('$.bindings[')+1) AS INTEGER)||'].params')
		THEN json_extract(d.doc,substr(p.path,1,length(p.path)-length('.params'))||'.kind') END
	FROM docs d,json_tree(d.doc) p WHERE p.key='password_secret_id'
)
SELECT p.sid,h.id,'linux-pkcs12-password' FROM passwords p
LEFT JOIN main.worker_hosts h ON h.id=p.host AND h.linux_scope<>'' AND json_type(h.linux_scope)='object'
	AND p.kind IN ('pkcs12_file','pkcs12_unit')`
