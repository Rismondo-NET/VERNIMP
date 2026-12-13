package cause

const F5InheritedClientSSL = "f5_inherited_client_ssl"

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		F5InheritedClientSSL: func(c Cause, _ bool) string {
			return text(c.Evidence, "children") + " inherit certKeyChain from BIG-IP profile " + text(c.Evidence, "profile") + "."
		},
	})
}
