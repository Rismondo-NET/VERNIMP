package store

import "context"

// generatedName is the name a certificate has when no person named it.
func generatedName(c Certificate) string {
	if len(c.Names) == 0 {
		return ""
	}
	return c.Names[0] + " (" + c.ID + ")"
}

// freeCertificateName is the base, or the base with the next number when
// another certificate has it: "printer.example.test (2)".
func freeCertificateName(ctx context.Context, q Querier, base string) (string, error) {
	var name string
	// ")" follows "(", so the range holds exactly what starts with "base (".
	err := q.QueryRowContext(ctx, `SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM certificates WHERE name=?1) THEN ?1
		ELSE ?1||' ('||(SELECT max(1,COALESCE(max(CAST(substr(name,length(?1)+3) AS INTEGER)),1))+1 FROM certificates
			WHERE name>=?1||' (' AND name<?1||' )')||')' END`, base).Scan(&name)
	return name, err
}
