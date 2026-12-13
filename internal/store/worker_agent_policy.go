package store

// WorkerAgentUpdatePolicySQL reads the effective policy from worker_hosts.
const WorkerAgentUpdatePolicySQL = `CASE WHEN environment='production' THEN
	COALESCE(NULLIF(production_agent_update_override,''),(SELECT production_default FROM worker_agent_update_policy WHERE id=1))
	ELSE agent_update_policy END`
