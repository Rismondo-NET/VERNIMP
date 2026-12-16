package engine

import "context"

// A job row names only its subject. These reads follow the subject's primary
// key to the certificate and the consumer an operator looks for in the log.
var logSubjects = map[string]string{
	"certificate": `SELECT c.id,c.name,'','' FROM certificates c WHERE c.id=?`,
	"deployment": `SELECT c.id,c.name,k.id,COALESCE(k.removed_name,k.name) FROM deployments d
		JOIN certificates c ON c.id=d.certificate_id JOIN consumers k ON k.id=d.consumer_id WHERE d.id=?`,
	"binding": `SELECT c.id,c.name,k.id,COALESCE(k.removed_name,k.name) FROM bindings b
		JOIN certificates c ON c.id=b.certificate_id JOIN consumers k ON k.id=b.consumer_id WHERE b.id=?`,
}

// logFields are the job attributes of the engine's log lines. The names are
// looked up with one read when a job finishes or a step waits for a retry,
// never per step. A failed or empty lookup leaves them out; it does not
// affect the job.
func (e *Engine) logFields(ctx context.Context, j Job) []any {
	fields := []any{"job", j.ID, "kind", j.Kind}
	if j.SubjectID == "" {
		return fields
	}
	fields = append(fields, "subject_type", j.SubjectType, "subject_id", j.SubjectID)
	query, ok := logSubjects[j.SubjectType]
	if !ok {
		return fields
	}
	var certificate, certificateName, consumer, consumerName string
	if err := e.DB.SQL().QueryRowContext(ctx, query, j.SubjectID).Scan(&certificate, &certificateName, &consumer, &consumerName); err != nil {
		return fields
	}
	fields = append(fields, "certificate_id", certificate, "certificate_name", certificateName)
	if consumer != "" {
		fields = append(fields, "consumer_id", consumer, "consumer_name", consumerName)
	}
	return fields
}
