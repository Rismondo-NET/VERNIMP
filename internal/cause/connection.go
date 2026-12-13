package cause

const (
	ConsumerEnvironmentMismatch        = "consumer_environment_mismatch"
	ConnectionChanged                  = "connection_changed"
	ConnectionInUseByHigherEnvironment = "connection_in_use_by_higher_environment"
)

func init() {
	registerFixedSentences(map[string]string{
		ConsumerEnvironmentMismatch:        "The consumer takes its connection's environment.",
		ConnectionChanged:                  "The connection's environment changed while you were editing it. Reload the connection and try again.",
		ConnectionInUseByHigherEnvironment: "A certificate bound through this connection uses a higher environment. Choose an environment that covers the certificate.",
	})
}
