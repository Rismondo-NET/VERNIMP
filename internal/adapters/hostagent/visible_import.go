package hostagent

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// DeliveryNotice is for a review only. Other Windows places import into the
// same store without Exchange's hidden import and checks. The catalogue has
// connector labels, not their FQDNs. Compare the enrolled computer name, and
// the fingerprints that mail services report with the earlier versions of the
// certificate: a service that has one takes the new version by the same names,
// or by the same issuer and subject. Describe possible users, never a predicted
// selection. Without services the text leaves out what the inspection found on
// the computer. alsoHere are the kinds of the other places of this certificate
// on the computer: where Mail services of Exchange is one, it manages the change.
func (*Adapter) DeliveryNotice(kind string, names, earlier, alsoHere []string, seen workerchan.ServiceInspection, now time.Time, services bool) string {
	if kind == workerchan.ExchangeBinding || bindingPlatform(kind) != "windows" || seen.Hostname == "" || slices.Contains(alsoHere, workerchan.ExchangeBinding) {
		return ""
	}
	host := strings.TrimSuffix(seen.Hostname, ".")
	var exact, covered bool
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		exact = exact || strings.EqualFold(name, host)
		covered = covered || namepolicy.MatchesDNSPattern(host, name)
	}
	var mail workerchan.ServiceCertificates
	for _, s := range seen.Services {
		if s.Service == workerchan.ExchangeBinding {
			mail = s
			break
		}
	}
	var named []string
	var ports []int
	if covered {
		named, ports = possibleMailServices(mail, exact)
	}
	older, olderPorts := mailServicesWith(mail, earlier)
	inUse := len(older)+len(olderPorts) > 0
	// Exchange is not installed by the way, so a computer without it stays
	// quiet however old the answer is.
	if mail.State == "absent" || !covered && !inUse {
		return ""
	}
	// The server reads each computer again after a week. One more day, so that
	// a computer it reads on time is not out of date.
	stale := !seen.ObservedAt.IsZero() && (seen.ObservedAt.After(now) || now.Sub(seen.ObservedAt) >= 8*24*time.Hour)
	fresh := !seen.ObservedAt.IsZero() && !stale
	users := mailList(append(named, older...), append(ports, olderPorts...))
	if len(users) == 0 && len(mail.Plan) > 0 && fresh {
		return ""
	}
	// The agent also says "unavailable" when it had no time left to look.
	unknown := mail.Service == "" || mail.State == "unavailable" || seen.ObservedAt.IsZero()
	advice := " To manage the change, choose Mail services of Exchange. You can also use a certificate that doesn’t cover the server’s name or continue as planned."
	if !covered {
		advice = " To manage the change, choose Mail services of Exchange. You can also give the mail services another certificate in Exchange first or continue as planned."
	}
	notice := "Exchange on this computer may also use this certificate for mail as soon as the agent imports it, including at each renewal."
	if inUse {
		notice = "Exchange on this computer uses an earlier version of this certificate for mail and may also use this one as soon as the agent imports it, including at each renewal."
	}
	if unknown || !services {
		notice = "If Exchange runs on this computer, it may also use this certificate for mail as soon as the agent imports it, including at each renewal."
	}
	if !services {
		return notice + advice
	}
	if len(users) > 0 {
		list := users[0]
		if len(users) > 1 {
			list = strings.Join(users[:len(users)-1], ", ") + " and " + users[len(users)-1]
		}
		notice += " The last inspection found " + list + ". Exchange decides which services switch."
	}
	switch {
	case mail.Service == "" && !seen.ObservedAt.IsZero():
		notice += " The last inspection did not report on Exchange. Open the computer and choose Inspect now. If this stays, update the agent."
	case unknown:
		notice += " This is not known yet. Open the computer and choose Inspect now to check."
	case stale:
		notice += " The inspection is out of date. Open the computer and choose Inspect now to check again."
	case len(mail.Plan) == 0:
		notice += " The full list of mail services is not known. Open the computer and choose Inspect now to check again."
	}
	if covered && !exact {
		notice += " Only IMAP and POP can use a wildcard."
	}
	return notice + advice
}

// Prefer the settings. Older reports have only the observed ports. A
// connector that names its certificate selects by issuer and subject.
func possibleMailServices(mail workerchan.ServiceCertificates, exact bool) (users []string, ports []int) {
	for _, p := range mail.Plan {
		switch {
		case p.Kind == "mail" && (p.ID == "IMAP" || p.ID == "POP"):
			users = append(users, p.ID)
		case exact && !p.Named && (p.Kind == "front" || p.Kind == "hub"):
			ports = append(ports, p.Ports...)
		}
	}
	if len(mail.Plan) == 0 {
		for _, u := range mail.Uses {
			if u.Place == "IMAP" || u.Place == "POP" {
				users = append(users, u.Place)
			} else if port, err := strconv.Atoi(u.MailPort()); exact && err == nil && u.Names == "" {
				ports = append(ports, port)
			}
		}
	}
	return users, ports
}

// mailServicesWith are the services that the last inspection found with one of
// the earlier versions, in its settings or on its ports.
func mailServicesWith(mail workerchan.ServiceCertificates, earlier []string) (users []string, ports []int) {
	if len(earlier) == 0 {
		return nil, nil
	}
	for _, p := range mail.Plan {
		if !slices.ContainsFunc(p.Certificates, func(fp string) bool { return slices.Contains(earlier, fp) }) {
			continue
		}
		switch p.Kind {
		case "mail":
			users = append(users, p.ID)
		case "send":
			users = append(users, "a send connector")
		default:
			ports = append(ports, p.Ports...)
		}
	}
	for _, u := range mail.Uses {
		if u.Fingerprint == "" || !slices.Contains(earlier, u.Fingerprint) {
			continue
		}
		if u.Place == "IMAP" || u.Place == "POP" {
			users = append(users, u.Place)
		} else if port, err := strconv.Atoi(u.MailPort()); err == nil {
			ports = append(ports, port)
		} else if strings.HasPrefix(u.Place, "Send connector") {
			users = append(users, "a send connector")
		}
	}
	return users, ports
}

// mailList names the services, the SMTP ports first.
func mailList(users []string, ports []int) []string {
	users = slices.Clone(users)
	slices.Sort(users)
	if len(ports) > 0 {
		ports = slices.Clone(ports)
		slices.Sort(ports)
		var numbers []string
		for _, port := range slices.Compact(ports) {
			numbers = append(numbers, strconv.Itoa(port))
		}
		label := "SMTP on port "
		if len(numbers) > 1 {
			label = "SMTP on ports "
		}
		users = append([]string{label + strings.Join(numbers, ", ")}, users...)
	}
	return slices.Compact(users)
}
