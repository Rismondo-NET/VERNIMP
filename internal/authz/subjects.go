package authz

import (
	"context"
	"encoding/json"
)

// ReadableSubjects is the rule of AuthorizeResources for reading, as a
// condition on the subject_type and subject_id of every row of a list. It is
// empty for a reader without a team scope.
func ReadableSubjects(ctx context.Context) (string, []any) {
	teams, limited := ReadableTeams(ctx)
	if !limited {
		return "", nil
	}
	ids, _ := json.Marshal(append([]string{}, teams...))
	const owned = ` IN (SELECT value FROM json_each(?) WHERE value<>'')`
	const paired = `JOIN certificates c ON c.id=p.certificate_id JOIN active_consumers k ON k.id=p.consumer_id
		WHERE p.id=subject_id AND c.owner_team_id` + owned + ` AND k.owner_team_id` + owned
	all := string(ids)
	return `CASE subject_type
		WHEN 'certificate' THEN EXISTS(SELECT 1 FROM certificates c WHERE c.id=subject_id AND c.owner_team_id` + owned + `)
		WHEN 'consumer' THEN EXISTS(SELECT 1 FROM active_consumers k WHERE k.id=subject_id AND k.owner_team_id` + owned + `)
		WHEN 'binding' THEN EXISTS(SELECT 1 FROM bindings p ` + paired + `)
		WHEN 'deployment' THEN EXISTS(SELECT 1 FROM deployments p ` + paired + `)
		ELSE 0 END`, []any{all, all, all, all, all, all}
}
