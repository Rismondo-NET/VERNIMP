package cause

const (
	DNSNotAuthoritative    = "dns_server_not_authoritative"
	DNSUpdateRefused       = "dns_update_refused"
	DNSKeyRejected         = "dns_tsig_key_rejected"
	DNSClockSkew           = "dns_tsig_clock_skew"
	DNSDelegationNeeded    = "dns_cname_missing"
	DNSAccountMissing      = "dns_account_missing"
	DNSProviderAuth        = "dns_provider_authentication_failed"
	DNSProviderThrottled   = "dns_provider_throttled"
	DNSProviderUnavailable = "dns_provider_unavailable"
	// DNSProviderUnreachable: a call to the provider ended without an answer.
	// Evidence: dnsProfileId and dnsProfile, its name.
	DNSProviderUnreachable = "dns_provider_unreachable"
	DNSResponseInvalid     = "dns_provider_response_invalid"
	DNSWriteUnknown        = "dns_provider_write_unknown"
	DNSETagConflict        = "dns_record_set_changed"
	DNSOwnershipConflict   = "dns_record_ownership_conflict"
	DNSChangeRejected      = "dns_record_change_rejected"
	DNSWorkerZoneRefused   = "dns_worker_zone_refused"
	DNSWorkerModuleMissing = "dns_worker_module_missing"
	DNSWorkerReadFailed    = "dns_worker_read_failed"
	// NameUnreachable: a name that HTTP-01 or TLS-ALPN-01 has to prove does not
	// lead to the validation listener of this server. Evidence: name, method,
	// reason (the constants of internal/challenge) and what was found.
	NameUnreachable = "name_validation_unreachable"
)

func nameUnreachable(c Cause) string {
	ev := c.Evidence
	name, port, found := text(ev, "name"), "80", text(ev, "found")
	method := "HTTP-01"
	tls := text(ev, "method") == "tls-alpn-01"
	if tls {
		port, method = "443", "TLS-ALPN-01"
	}
	switch text(ev, "reason") {
	case "listener_off":
		return "The " + method + " listener of this server is off, so a CA cannot check " + name + ". A server administrator turns it on under Settings > Server settings > Listeners"
	case "permission_waiting":
		return "A platform administrator has to allow " + name + " for the validation listeners of this server. The request is in Settings > Installation alerts. The certificate continues by itself after that. A DNS provider needs no permission"
	case "permission_refused":
		return "A platform administrator refused " + name + " for the validation listeners of this server. Use a DNS provider for this name"
	case "unresolved":
		return name + " has no address in DNS. Create an A or AAAA record that leads to this server"
	case "address_refused":
		return name + " leads to an address this server may not check. A private address must be in the device networks of the environment, or belong to this server"
	case "no_answer":
		return "Nothing answered at " + name + " on port " + port + " (" + found + "). Open the port in the firewall and forward it to the validation listener. If the name works from the internet, this server needs a way to reach it too: NAT loopback, or an internal DNS record"
	case "redirected":
		return name + " redirects the validation request to " + found + ", and VERNIMP answers only under " + name + ". Exclude /.well-known/acme-challenge/ from the redirect"
	}
	if tls {
		return "Another server answers at " + name + " on port 443. Point the name at this server, or pass TLS connections for it through to the validation listener unopened"
	}
	return "Another server answers at " + name + " on port 80 (" + found + "). Point the name at this server, or forward /.well-known/acme-challenge/ to the validation listener with the original Host header"
}

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		NameUnreachable: func(c Cause, rolledBack bool) string { return finishSentence(nameUnreachable(c), rolledBack) },
		DNSWorkerZoneRefused: func(_ Cause, rolledBack bool) string {
			return finishSentence("The worker refused the DNS zone. Check its local list of allowed zones", rolledBack)
		},
		DNSWorkerModuleMissing: func(_ Cause, rolledBack bool) string {
			return finishSentence("The worker could not load DnsServer. Check that the DNS Server role and its PowerShell tools are installed", rolledBack)
		},
		DNSWorkerReadFailed: func(_ Cause, rolledBack bool) string {
			return finishSentence("The worker could not read the challenge TXT record. Check that the selected server hosts the zone", rolledBack)
		},
		DNSProviderAuth: func(c Cause, rolledBack bool) string {
			if name := text(c.Evidence, "dnsProfile"); name != "" {
				return finishSentence("DNS provider "+name+" refused access to the zone", rolledBack)
			}
			return finishSentence("Check the DNS profile's credential and its access to the zone", rolledBack)
		},
		DNSProviderThrottled: func(_ Cause, rolledBack bool) string {
			return finishSentence("The DNS provider asked VERNIMP to wait before trying again", rolledBack)
		},
		DNSProviderUnreachable: func(c Cause, rolledBack bool) string {
			if name := text(c.Evidence, "dnsProfile"); name != "" {
				return finishSentence("DNS provider "+name+" did not answer", rolledBack)
			}
			return finishSentence("The DNS provider did not answer", rolledBack)
		},
		DNSProviderUnavailable: func(c Cause, rolledBack bool) string {
			if name := text(c.Evidence, "dnsProfile"); name != "" {
				return finishSentence("DNS provider "+name+" is unavailable", rolledBack)
			}
			return finishSentence("The DNS provider is unavailable. Check its service and the server's network access", rolledBack)
		},
		DNSResponseInvalid: func(_ Cause, rolledBack bool) string {
			return finishSentence("The DNS provider did not return a usable TXT record set", rolledBack)
		},
		DNSWriteUnknown: func(_ Cause, rolledBack bool) string {
			return finishSentence("The DNS provider did not confirm the change. VERNIMP checks the TXT record set before trying again", rolledBack)
		},
		DNSETagConflict: func(_ Cause, rolledBack bool) string {
			return finishSentence("Another change updated the DNS record set while VERNIMP was working. VERNIMP reads the current values before trying again", rolledBack)
		},
		DNSOwnershipConflict: func(_ Cause, rolledBack bool) string {
			return finishSentence("The TXT value and its marker do not match. Check the original zone and change history before removing anything", rolledBack)
		},
		DNSChangeRejected: func(_ Cause, rolledBack bool) string {
			return finishSentence("The provider rejected the DNS change. Check the record set and zone settings", rolledBack)
		},
		DNSNotAuthoritative: func(c Cause, rolledBack bool) string {
			ev := c.Evidence
			at := endpointSuffix(ev)
			var s string
			s = "The DNS server answered that it is not authoritative for the zone" + at + ". Check that the zone name of the DNS profile is the zone the server hosts, or set the zone override"
			return finishSentence(s, rolledBack)
		},
		DNSUpdateRefused: func(c Cause, rolledBack bool) string {
			ev := c.Evidence
			at := endpointSuffix(ev)
			var s string
			s = "The DNS server refused the dynamic update" + at + ". Check the TSIG key name, algorithm and secret. Then check that the update policy lets this key add and delete TXT records at the exact _acme-challenge name"
			return finishSentence(s, rolledBack)
		},
		DNSKeyRejected: func(c Cause, rolledBack bool) string {
			ev := c.Evidence
			at := endpointSuffix(ev)
			var s string
			s = "The DNS server did not accept the TSIG key" + at + ". Check the key name, the algorithm and the secret against the server's configuration. Nothing calls it again until the credential is replaced"
			return finishSentence(s, rolledBack)
		},
		DNSClockSkew: func(c Cause, rolledBack bool) string {
			ev := c.Evidence
			at := endpointSuffix(ev)
			var s string
			s = "The DNS server rejected the time of the update" + at + " (TSIG BADTIME). The clocks of this host and the DNS server differ by more than the allowed few minutes: check time synchronisation on both"
			return finishSentence(s, rolledBack)
		},
		DNSDelegationNeeded: func(c Cause, rolledBack bool) string {
			ev := c.Evidence
			var s string
			s = "The challenge name is not delegated to acme-dns the way this profile needs"
			if n, t := text(ev, "name"), text(ev, "target"); n != "" && t != "" {
				s += ": create the DNS record " + n + " CNAME " + t
				if f := text(ev, "found"); f != "" {
					s += " (today it points to " + f + ")"
				}
			}
			return finishSentence(s, rolledBack)
		},
		DNSAccountMissing: func(c Cause, rolledBack bool) string {
			ev := c.Evidence
			var s string
			s = "This DNS profile has no acme-dns account for the name it was asked to write"
			if n := text(ev, "name"); n != "" {
				s += " (" + n + ")"
			}
			s += ". Add the account of that name to the credential"
			return finishSentence(s, rolledBack)
		},
	})
}
