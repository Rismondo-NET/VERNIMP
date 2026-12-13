package cause

const (
	ConsoleNames       = "console_names"
	ConsoleCertificate = "console_certificate"
)

func init() {
	registerFixedSentences(map[string]string{
		ConsoleNames:       "The console has no certificate for one or more of its names.",
		ConsoleCertificate: "The console's own certificate needs attention: it could not be renewed, or the internal CA that signs it runs out soon.",
	})
}
