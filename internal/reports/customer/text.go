package customer

// Every text of the report in each language. A test keeps the keys equal.
// Wording rule: "confirmed live" appears only where a live check was recorded.
var texts = map[string]map[string]string{
	"en": {
		"former": "Former certificate", "former.service": "a service", "former.at": "a service",
		"cert.valid": "Valid", "cert.attention": "Needs attention", "cert.expired": "Expired or revoked", "cert.missing": "Not issued yet",

		"do.manual":  "A new certificate must be signed by the certification authority before %s.",
		"do.expired": "The certificate expired on %s and must be replaced.", "do.revoked": "The certificate was revoked and must be replaced.",
		"do.paused": "Renewal is paused. The certificate expires on %s.", "do.held": "Renewal is on hold. The certificate expires on %s.",
		"do.unplanned": "No renewal is planned. The certificate expires on %s.", "do.late": "The planned renewal is overdue. The certificate expires on %s.",
		"do.missing": "The certificate has not been issued yet.", "do.failed": "The last installation or live check failed on %s.", "do.unconfirmed": "Use of the current certificate is not confirmed on %s.",
		"do.incident": "%s (since %s)", "do.incident.before": "%s (since before %s)", "do.service": "%s (last check on %s)",

		"issue.renewed": "Renewed", "issue.first": "First issued", "issue.added": "Added to management",
		"delivery.live": "Confirmed live", "delivery.nocheck": "Installed, no live check", "delivery.checkfailed": "Live check failed", "delivery.failed": "Failed",
		"delivery.restored": "Previous certificate restored", "delivery.stopped": "Stopped before any change", "delivery.progress": "In progress", "delivery.unconfirmed": "Not confirmed",
		"service.expected": "Expected certificate in use", "service.observed": "Reachable, certificate valid", "service.expired": "Expired certificate in use", "service.different": "Different certificate in use",
		"service.name": "Certificate does not match the name", "service.unreachable": "Not reachable at the last check", "service.unknown": "Not checked yet", "service.before": "Checked before the last renewal",
		"service.chain": "Reachable, certificate chain incomplete or not trusted", "service.expectedchain": "Expected certificate in use, chain incomplete or not trusted", "service.joined": "Not checked since the certificate joined this team",
		"incident.issuance": "A certificate could not be issued as planned", "incident.expiring": "A certificate was close to expiry", "incident.expired": "A certificate expired",
		"incident.delivery": "Installing a certificate failed", "incident.serving": "A live check did not find the expected certificate", "incident.chain": "The certificate chain was incomplete or not trusted",
		"incident.name": "The certificate did not match the server name", "incident.unreachable": "The service was not reachable during a check", "incident.weak": "A certificate used a weak key or signature", "incident.leaked": "The private key was reported as leaked, and a certificate with this key is still valid", "incident.revoked": "A revoked certificate is still in use", "incident.shown": "A live check saw an expired certificate",
		"incident.other": "Another certificate problem was recorded",
		"resolved.live":  "Installed and confirmed live", "resolved.delivered": "Installed again, no live check", "resolved.restored": "Previous certificate restored", "resolved.issued": "New certificate issued",
		"resolved.cleared": "No longer detected", "resolved.ended": "Closed because the monitored object was changed or removed", "resolved.moved": "Still open when the certificate left this report", "resolved.lost": "Last seen at this time", "resolved.repaired": "Another certificate in use", "resolved.open": "Still open", "before": "before %s",
		"next.planned": "Renewal planned from %s", "next.due": "Renewal is due", "next.late": "Renewal is overdue", "next.client": "Renewed on your system", "next.paused": "Renewal is paused",
		"next.manual": "Needs a certificate signed by the authority", "next.held": "Renewal is on hold", "next.unplanned": "No renewal planned", "next.revoked": "Revoked, must be replaced", "next.issue": "First issue is outstanding",
		"live.of": "%d of %d confirmed live", "live.none": "No installation recorded",

		"col.certificate": "Certificate", "col.date": "Date", "col.event": "Event", "col.previous": "Previous expiry", "col.expiry": "Valid until", "col.serial": "Serial number", "col.place": "Service", "col.result": "Result",
		"col.checked": "Live check", "col.end": "End", "col.resolution": "Resolution", "col.next": "Next step", "col.issuer": "Issuer", "col.live": "Use", "col.names": "All names",
		"n.place.one": "1 installation", "n.place": "%d installations",
		"internal": "Internal address", "unnamed": "Certificate without a name", "unknown": "Not recorded",
		"mail.test":     "This is a test. It was not sent to the customer.",
		"mail.attached": "The full report is attached as a PDF, the list as CSV.", "mail.reply": "Questions? Just reply to this mail.",

		"csv.record": "Record", "csv.from": "Period from", "csv.to": "Period to", "csv.asof": "Data as of", "csv.customer": "Customer", "csv.fingerprint": "SHA-256 fingerprint", "csv.zone": "Time zone",
		"csv.kind.certificate": "Certificate", "csv.kind.issue": "Issue", "csv.kind.delivery": "Installation", "csv.kind.service": "Service", "csv.kind.incident": "Incident",
	},
	"de": {
		"former": "Früheres Zertifikat", "former.service": "ein Dienst", "former.at": "einem Dienst",
		"cert.valid": "Gültig", "cert.attention": "Klärungsbedarf", "cert.expired": "Abgelaufen oder widerrufen", "cert.missing": "Noch nicht ausgestellt",

		"do.manual":  "Die Zertifizierungsstelle muss vor dem %s ein neues Zertifikat signieren.",
		"do.expired": "Das Zertifikat ist am %s abgelaufen und muss ersetzt werden.", "do.revoked": "Das Zertifikat wurde widerrufen und muss ersetzt werden.",
		"do.paused": "Die Erneuerung ist pausiert. Das Zertifikat läuft am %s ab.", "do.held": "Die Erneuerung ist angehalten. Das Zertifikat läuft am %s ab.",
		"do.unplanned": "Es ist keine Erneuerung geplant. Das Zertifikat läuft am %s ab.", "do.late": "Die geplante Erneuerung ist überfällig. Das Zertifikat läuft am %s ab.",
		"do.missing": "Das Zertifikat wurde noch nicht ausgestellt.", "do.failed": "Die letzte Installation oder Live-Prüfung ist bei %s fehlgeschlagen.", "do.unconfirmed": "Die Verwendung des aktuellen Zertifikats ist bei %s nicht bestätigt.",
		"do.incident": "%s (seit %s)", "do.incident.before": "%s (seit einem Zeitpunkt vor dem %s)", "do.service": "%s (letzte Prüfung am %s)",

		"issue.renewed": "Erneuert", "issue.first": "Erstmals ausgestellt", "issue.added": "In die Verwaltung übernommen",
		"delivery.live": "Live bestätigt", "delivery.nocheck": "Installiert, ohne Live-Prüfung", "delivery.checkfailed": "Live-Prüfung fehlgeschlagen", "delivery.failed": "Fehlgeschlagen",
		"delivery.restored": "Vorheriges Zertifikat wiederhergestellt", "delivery.stopped": "Abgebrochen, nichts geändert", "delivery.progress": "In Arbeit", "delivery.unconfirmed": "Nicht bestätigt",
		"service.expected": "Erwartetes Zertifikat in Verwendung", "service.observed": "Erreichbar, Zertifikat gültig", "service.expired": "Abgelaufenes Zertifikat in Verwendung", "service.different": "Anderes Zertifikat in Verwendung",
		"service.name": "Zertifikat passt nicht zum Namen", "service.unreachable": "Bei der letzten Prüfung nicht erreichbar", "service.unknown": "Noch nicht geprüft", "service.before": "Vor der letzten Erneuerung geprüft",
		"service.chain": "Erreichbar, Zertifikatskette unvollständig oder nicht vertrauenswürdig", "service.expectedchain": "Erwartetes Zertifikat in Verwendung, Kette unvollständig oder nicht vertrauenswürdig", "service.joined": "Noch nicht geprüft, seit das Zertifikat zu diesem Team gehört",
		"incident.issuance": "Ein Zertifikat konnte nicht wie geplant ausgestellt werden", "incident.expiring": "Ein Zertifikat stand kurz vor dem Ablauf", "incident.expired": "Ein Zertifikat ist abgelaufen",
		"incident.delivery": "Die Installation eines Zertifikats ist fehlgeschlagen", "incident.serving": "Eine Live-Prüfung fand nicht das erwartete Zertifikat", "incident.chain": "Die Zertifikatskette war unvollständig oder nicht vertrauenswürdig",
		"incident.name": "Das Zertifikat passte nicht zum Servernamen", "incident.unreachable": "Der Dienst war bei einer Prüfung nicht erreichbar", "incident.weak": "Ein Zertifikat verwendete einen schwachen Schlüssel oder eine schwache Signatur", "incident.leaked": "Der private Schlüssel wurde als bekannt geworden gemeldet, und ein Zertifikat mit diesem Schlüssel ist noch gültig", "incident.revoked": "Ein widerrufenes Zertifikat ist noch in Verwendung", "incident.shown": "Eine Live-Prüfung sah ein abgelaufenes Zertifikat",
		"incident.other": "Ein anderes Zertifikatsproblem wurde aufgezeichnet",
		"resolved.live":  "Installiert und live bestätigt", "resolved.delivered": "Erneut installiert, ohne Live-Prüfung", "resolved.restored": "Vorheriges Zertifikat wiederhergestellt", "resolved.issued": "Neues Zertifikat ausgestellt",
		"resolved.cleared": "Nicht mehr festgestellt", "resolved.ended": "Beendet, weil das überwachte Objekt geändert oder entfernt wurde", "resolved.moved": "Noch offen, als das Zertifikat diesen Bericht verließ", "resolved.lost": "Zuletzt zu diesem Zeitpunkt gesehen", "resolved.repaired": "Anderes Zertifikat in Verwendung", "resolved.open": "Noch offen", "before": "vor dem %s",
		"next.planned": "Erneuerung geplant ab %s", "next.due": "Erneuerung ist fällig", "next.late": "Erneuerung ist überfällig", "next.client": "Wird auf Ihrem System erneuert", "next.paused": "Erneuerung ist pausiert",
		"next.manual": "Benötigt ein von der Zertifizierungsstelle signiertes Zertifikat", "next.held": "Erneuerung ist angehalten", "next.unplanned": "Keine Erneuerung geplant", "next.revoked": "Widerrufen, muss ersetzt werden", "next.issue": "Erstausstellung steht aus",
		"live.of": "%d von %d live bestätigt", "live.none": "Keine Installation aufgezeichnet",

		"col.certificate": "Zertifikat", "col.date": "Datum", "col.event": "Ereignis", "col.previous": "Bisher gültig bis", "col.expiry": "Gültig bis", "col.serial": "Seriennummer", "col.place": "Dienst", "col.result": "Ergebnis",
		"col.checked": "Live-Prüfung", "col.end": "Ende", "col.resolution": "Behebung", "col.next": "Nächster Schritt", "col.issuer": "Aussteller", "col.live": "Verwendung", "col.names": "Alle Namen",
		"n.place.one": "1 Installation", "n.place": "%d Installationen",
		"internal": "Interne Adresse", "unnamed": "Zertifikat ohne Namen", "unknown": "Nicht aufgezeichnet",
		"mail.test":     "Dies ist ein Test. Er wurde nicht an den Kunden gesendet.",
		"mail.attached": "Der ganze Bericht liegt als PDF bei, die Liste als CSV.", "mail.reply": "Fragen? Antworten Sie einfach auf diese Mail.",

		"csv.record": "Datensatz", "csv.from": "Zeitraum von", "csv.to": "Zeitraum bis", "csv.asof": "Datenstand", "csv.customer": "Kunde", "csv.fingerprint": "SHA-256-Fingerabdruck", "csv.zone": "Zeitzone",
		"csv.kind.certificate": "Zertifikat", "csv.kind.issue": "Ausstellung", "csv.kind.delivery": "Installation", "csv.kind.service": "Dienst", "csv.kind.incident": "Störung",
	},
}
