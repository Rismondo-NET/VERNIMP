package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// splitLinuxSecretRefs has already checked every password's exact path,
// host, kind, scope, purpose and text ID. Walk the same occurrences, without
// DISTINCT, retaining the consumer chain and the position lost by that rule.
// A malformed or unrecognised occurrence must produce a NULL, not disappear.
func retainedLinuxReferences(ctx context.Context, tx *sql.Tx, enc *json.Encoder) bool {
	var invalid bool
	if tx.QueryRowContext(ctx, retainedInvalidDocuments).Scan(&invalid) != nil || invalid {
		return false
	}
	for _, part := range []struct{ name, fields, from string }{
		{"bindings", `r.id,r.consumer_id,r.connection_profile_id,r.certificate_id,r.kind`,
			`main.bindings r JOIN json_tree(r.params) p`},
		// binding_key can contain an entire parameter map. Use the stable
		// historical binding ID, requiring it to identify exactly one row.
		{"deployment_bindings", `r.deployment_id,r.binding_id,d.consumer_id,ifnull(c.connection_profile_id,0),d.certificate_id,d.version_id,r.kind,
			CASE WHEN (SELECT count(*) FROM main.deployment_bindings b
				WHERE b.deployment_id=r.deployment_id AND b.binding_id=r.binding_id)=1 THEN 1 END`,
			`main.deployment_bindings r LEFT JOIN main.deployments d ON d.id=r.deployment_id
			LEFT JOIN main.consumers c ON c.id=d.consumer_id JOIN json_tree(r.params) p`},
		{"worker_operations", retainedOperationFields + `,
			CASE WHEN p.path='$.binding.params' THEN 'binding' ELSE 'bindings' END,
			CASE WHEN p.path='$.binding.params' THEN 0 ELSE CAST(substr(p.path,length('$.bindings[')+1) AS INTEGER) END,
			json_extract(r.operation,substr(p.path,1,length(p.path)-length('.params'))||'.kind')`,
			`main.worker_operations r JOIN json_tree(r.operation) p`},
		{"jobs", `r.id,r.kind,r.subject_id,json_extract(r.params,'$.connection'),j.key,
			CASE WHEN r.kind='inspect_host' THEN CAST(substr(p.path,length('$[')+1) AS INTEGER) ELSE 0 END,
			json_extract(j.value,substr(p.path,1,length(p.path)-length('.params'))||'.kind')`,
			`main.jobs r JOIN json_each(r.params) j ON r.kind IN ('preflight_binding','inspect_host')
			AND j.key IN ('binding','bindings') JOIN json_tree(j.value) p`},
	} {
		// The first three fields must come from a matching, validated secret.
		// The final sort keys disambiguate deployment rows and array positions;
		// the path is used in SQLite only, not serialized into the commitment.
		query := `SELECT s.id,s.object_id,s.purpose,` + part.fields + ` FROM ` + part.from + `
			LEFT JOIN main.secrets s ON p.key='password_secret_id' AND s.id=p.atom AND s.purpose='linux-pkcs12-password'
			WHERE lower(p.key)='secret_id' OR lower(p.key) GLOB '*_secret_id'
			ORDER BY 1 COLLATE BINARY,4 COLLATE BINARY,5 COLLATE BINARY,p.path COLLATE BINARY`
		if enc.Encode(part.name) != nil || !retainedReferenceRows(ctx, tx, enc, query) {
			return false
		}
	}
	return true
}

// Reject case aliases and ambiguous outer job keys even if no canonical
// password key would be visible to the ownership rule. Jobs store their
// binding or array as JSON *text* inside a second document.
const retainedInvalidDocuments = `WITH jobs AS (
	SELECT id,kind,params FROM main.jobs WHERE kind IN ('inspect_host','preflight_binding')
), maps(doc) AS (
	SELECT params FROM main.bindings UNION ALL SELECT params FROM main.deployment_bindings
	UNION ALL SELECT params FROM jobs
), nested(layout,doc) AS (
	SELECT 'operation',operation FROM main.worker_operations
	UNION ALL SELECT j.key,j.value FROM jobs r JOIN json_each(r.params) j WHERE j.key IN ('binding','bindings')
)
SELECT EXISTS(SELECT 1 FROM maps WHERE typeof(doc)<>'text' OR NOT json_valid(doc) OR json_type(doc) NOT IN ('object','null'))
	OR EXISTS(SELECT 1 FROM jobs r JOIN json_each(r.params) j
		WHERE j.type<>'text' OR lower(j.key)='secret_id' OR lower(j.key) GLOB '*_secret_id'
		OR (lower(j.key) IN ('connection','binding','bindings') AND j.key<>lower(j.key))
		OR (j.key='binding' AND r.kind<>'preflight_binding') OR (j.key='bindings' AND r.kind<>'inspect_host'))
	OR EXISTS(SELECT 1 FROM jobs r JOIN json_each(r.params) j GROUP BY r.id,j.key HAVING count(*)>1)
	OR EXISTS(SELECT 1 FROM nested WHERE typeof(doc)<>'text' OR NOT json_valid(doc)
		OR CASE WHEN layout='bindings' THEN json_type(doc) NOT IN ('array','null') ELSE json_type(doc)<>'object' END)
	OR EXISTS(SELECT 1 FROM nested n JOIN json_tree(n.doc) j WHERE
		(lower(j.key) IN ('binding','bindings','params','kind') AND j.key<>lower(j.key))
		OR (j.key='params' AND j.type NOT IN ('object','null'))
		OR (n.layout='operation' AND j.path='$' AND ((j.key='binding' AND j.type<>'object')
			OR (j.key='bindings' AND j.type<>'array')))
		OR (((n.layout='operation' AND j.path='$.bindings') OR (n.layout='bindings' AND j.path='$'))
			AND j.key IS NOT NULL AND j.type<>'object'))`
