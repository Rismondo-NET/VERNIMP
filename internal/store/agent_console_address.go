package store

import "context"

// Bind the preference to the installation it was reviewed against. The
// version is shared with agent links so neither editor can silently win.
func GetServerConsoleAddress(ctx context.Context, q Querier) (string, string, error) {
	var selected, base string
	err := q.QueryRowContext(ctx, `SELECT server_url,saved_default FROM agent_console_address WHERE singleton=1`).Scan(&selected, &base)
	return selected, base, err
}

func SetServerConsoleAddress(ctx context.Context, q Querier, selected, savedDefault string) (int64, error) {
	var version int64
	err := q.QueryRowContext(ctx, `UPDATE agent_console_address SET server_url=?,saved_default=?,version=version+1 WHERE singleton=1 RETURNING version`, selected, savedDefault).Scan(&version)
	return version, err
}

func GetAgentConsoleAddress(ctx context.Context, q Querier) (string, int64, error) {
	var selected string
	var version int64
	err := q.QueryRowContext(ctx, `SELECT selected_url,version FROM agent_console_address WHERE singleton=1`).Scan(&selected, &version)
	return selected, version, err
}

func SetAgentConsoleAddress(ctx context.Context, q Querier, selected string) (int64, error) {
	var version int64
	err := q.QueryRowContext(ctx, `UPDATE agent_console_address SET selected_url=?,version=version+1 WHERE singleton=1 RETURNING version`, selected).Scan(&version)
	return version, err
}
