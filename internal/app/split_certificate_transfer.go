package app

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const splitVersionIDs = "SELECT id FROM main.versions ORDER BY id COLLATE BINARY"

// splitUnreadableKeys names every stored key that the conversion could not carry:
// it does not open, does not belong to its certificate or has no owner. One of
// them would otherwise stop the conversion in the middle. The second result is
// false when the check itself could not finish. A version whose key is missing
// without a record of why is listed apart, with what still needs it: erased
// gives the fingerprint of each version whose key was deleted on purpose.
func splitUnreadableKeys(ctx context.Context, tx *sql.Tx, plan store.SplitSecretPlan, ring *vault.Vault, erased map[string]string, now time.Time) (out, lost []httpapi.ConversionObject, ok bool) {
	if plan == nil {
		return nil, nil, false
	}
	return splitKeyProblems(ctx, tx, plan, ring, erased, now)
}

// splitKeyProblems also works without a plan, for a list that names everything
// at once: another obstacle then keeps the owners of the credentials open, and
// only what cannot be opened is reported.
func splitKeyProblems(ctx context.Context, tx *sql.Tx, plan store.SplitSecretPlan, ring *vault.Vault, erased map[string]string, now time.Time) (out, lost []httpapi.ConversionObject, ok bool) {
	if ctx == nil || ctx.Err() != nil || tx == nil || ring == nil {
		return nil, nil, false
	}
	var readOnly bool
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&readOnly) != nil || !readOnly || !splitVersionNamesSafe(ctx, tx) {
		return nil, nil, false
	}
	named := map[string]bool{} // secrets that an entry already covers
	needs, err := readKeylessNeeds(ctx, tx, now)
	if err != nil {
		return nil, nil, false
	}
	versions, ok := splitACMEColumn(ctx, tx, splitVersionIDs)
	if !ok {
		return nil, nil, false
	}
	for _, id := range versions {
		v, err := store.GetVersion(ctx, tx, id)
		if err != nil {
			return nil, nil, false
		}
		list, need := &out, ""
		if v.ID == id && v.CertificateID != "" && (plan == nil || splitVersionKeyPlanned(plan, v)) && checkSplitLeaf(ctx, tx, ring, v) {
			if v.KeySecretID != "" {
				continue
			}
			explained, err := splitKeylessExplained(ctx, tx, v, erased)
			if err != nil {
				return nil, nil, false
			}
			if need = needs.of(v); explained || need == "" {
				continue
			}
			list = &lost
		}
		named[v.KeySecretID] = true
		var name string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM main.certificates WHERE id=?`, v.CertificateID).Scan(&name); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, false
		}
		entry := httpapi.ConversionObject{Label: "Certificate " + cmp.Or(name, v.CertificateID), Link: "#certificates/" + v.CertificateID, Hint: replaceCertificateHint}
		if need != "" {
			entry.Label += fmt.Sprintf(", version %d: %s", needs.number[v.ID], need)
			entry.Hint = reissueHint
		}
		if !slices.Contains(*list, entry) {
			*list = append(*list, entry)
		}
	}
	profiles, ok := splitACMEColumn(ctx, tx, splitACMEProfiles)
	if !ok {
		return nil, nil, false
	}
	for _, id := range profiles {
		if checkSplitACMEProfile(ctx, tx, ring, id) {
			continue
		}
		name := id
		if p, err := store.GetCAProfile(ctx, tx, id); err == nil {
			named[p.AccountKeySecretID], named[p.EABSecretID] = true, true
			name = cmp.Or(p.Name, id)
		}
		out = append(out, httpapi.ConversionObject{Label: "Account key of the CA profile " + name, Link: "#settings/ca", Hint: retireCAHint})
	}
	keys := keystore.Keystore{Vault: ring}
	// The backup of the conversion refuses these too, but only after admission.
	unproven, err := issuingca.UnprovenKeys(ctx, tx, &keys)
	if err != nil {
		return nil, nil, false
	}
	for _, id := range slices.Sorted(maps.Keys(unproven)) {
		named[id] = true
		name := unproven[id]
		if p, err := store.GetCAProfile(ctx, tx, name); err == nil {
			name = cmp.Or(p.Name, name)
		}
		out = append(out, httpapi.ConversionObject{Label: "Key of the internal CA " + name, Link: "#settings/ca", Hint: restoreCAHint})
	}
	rows, err := tx.QueryContext(ctx, splitSecretOwners)
	if err != nil {
		return nil, nil, false
	}
	defer rows.Close()
	for rows.Next() {
		var id, certificate, object, purpose, name string
		if rows.Scan(&id, &certificate, &object, &purpose, &name) != nil {
			return nil, nil, false
		}
		secret, err := keys.Typed(ctx, tx, id, object, purpose) // calls no secret store
		secret.Zero()
		if (err != nil || plan != nil && plan[id] == store.SplitSecretUnknown) && !named[id] {
			if certificate != "" { // the key of an order that did not lead to a version
				if err := tx.QueryRowContext(ctx, `SELECT name FROM main.certificates WHERE id=?`, certificate).Scan(&name); err != nil && !errors.Is(err, sql.ErrNoRows) {
					return nil, nil, false
				}
				object = certificate
			}
			out = append(out, unreadableCredential(purpose, object, name))
		}
	}
	return out, lost, rows.Err() == nil && ctx.Err() == nil
}

// keylessNeeds tells what a version without a key would still be needed for.
type keylessNeeds struct {
	uses    retention.Uses
	number  map[string]int
	current map[string]bool // newest version of a certificate in use
}

func readKeylessNeeds(ctx context.Context, tx *sql.Tx, now time.Time) (n keylessNeeds, err error) {
	if n.uses, err = retention.ReadUses(ctx, tx, now); err != nil {
		return n, err
	}
	n.number, n.current = map[string]int{}, map[string]bool{}
	rows, err := tx.QueryContext(ctx, `SELECT v.id,v.deleted_before+row_number() OVER (PARTITION BY v.certificate_id ORDER BY v.created_ms,v.rowid),
		row_number() OVER (PARTITION BY v.certificate_id ORDER BY v.created_ms DESC,v.rowid DESC)=1 AND coalesce(c.archived,0)=0
		FROM main.versions v LEFT JOIN main.certificates c ON c.id=v.certificate_id`)
	if err != nil {
		return n, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var number int
		var current bool
		if err := rows.Scan(&id, &number, &current); err != nil {
			return n, err
		}
		n.number[id], n.current[id] = number, current
	}
	return n, rows.Err()
}

// of returns the reason, or "" for a version that nothing serves, that no
// rollback would put back and that a newer one has replaced. Its key is not
// missed by anybody, before the conversion or afterwards.
func (n keylessNeeds) of(v store.Version) string {
	if why := n.uses.Of(v.ID, v.Fingerprint); why != "" {
		return why
	}
	if n.current[v.ID] {
		return "It is the current version."
	}
	return ""
}

// splitSecretOwners also gives the name that people know the owner by.
const splitSecretOwners = `SELECT s.id,CASE s.purpose WHEN 'certificate-key' THEN coalesce(
	(SELECT certificate_id FROM main.acme_orders WHERE id=s.object_id),(SELECT certificate_id FROM main.manual_certificate_requests WHERE id=s.object_id),
	(SELECT subject_id FROM main.jobs WHERE id=s.object_id AND subject_type='certificate'),(SELECT certificate_id FROM main.versions WHERE order_id=s.object_id),'')
	ELSE '' END,s.object_id,s.purpose,coalesce((SELECT name FROM main.dns_profiles WHERE id=s.object_id),
	(SELECT name FROM main.connection_profiles WHERE id=s.object_id),(SELECT name FROM main.ca_profiles WHERE id=s.object_id),
	(SELECT name FROM main.secret_stores WHERE id=s.object_id),
	(SELECT json_extract(settings,'$.name') FROM main.discovery_ssh_hosts WHERE id=s.object_id),
	(SELECT name FROM main.notification_channels WHERE id=s.object_id),(SELECT name FROM main.discovery_sources WHERE id=s.object_id),
	(SELECT hostname FROM main.worker_hosts WHERE id=s.object_id),
	(SELECT nullif(e.label,'')||' in '||p.name FROM main.acmes_eab e JOIN main.acmes_profiles p ON p.id=e.profile_id WHERE e.id=s.object_id),
	(SELECT p.name FROM main.scep_credentials c JOIN main.scep_profiles p ON p.id=c.profile_id WHERE c.id=s.object_id),
	(SELECT h.hostname FROM main.worker_operations o JOIN main.worker_hosts h ON h.id=o.host_id WHERE o.id=s.object_id),'') AS owner_name
	FROM main.secrets s ORDER BY s.id COLLATE BINARY`

// unreadableCredential names a stored credential, the page to replace it on and
// what to choose there.
func unreadableCredential(purpose, object, name string) httpapi.ConversionObject {
	entry := func(label, link, hint string) httpapi.ConversionObject {
		return httpapi.ConversionObject{Label: label, Link: link, Hint: hint}
	}
	name = cmp.Or(name, object)
	switch purpose {
	case "certificate-key":
		return entry("Key of an order for the certificate "+name, "#certificates/"+object, replaceCertificateHint)
	case "dns-credential":
		return entry("Credential of the DNS provider "+name, "#settings/dns", "Choose Replace credential… to enter a new one.")
	case "device-token", "supplied_secret":
		return entry("Credential of the connection "+name, "#consumers/connections/"+object, "Choose Replace credential… to enter a new one.")
	case "secret-store-sign-in":
		return entry("Sign-in of the secret store "+name, "#settings/secret-stores", "Edit the store and enter the secret ID again.")
	case "certificate_assertion":
		return entry("Credential of the connection "+name, "#consumers/connections/"+object, "Prepare a replacement there and activate it. Discard one that is prepared already.")
	case "acme-account-key", "acme-eab-hmac-key":
		return entry("Account of the CA profile "+name, "#settings/ca", retireCAHint)
	case "issuing-ca-key":
		return entry("Key of the internal CA "+name, "#settings/ca", restoreCAHint)
	case "acme-server-eab":
		return entry("Registration credential "+name, "#settings/acme", "Choose Revoke… and create a new one for the client.")
	case "scep-challenge":
		return entry("Shared challenge of the SCEP profile "+name, "#settings/scep", "Choose Replace challenge… to set a new one.")
	case "scep-ra-key", "scep-intune-key":
		return entry("Key of the enrollment profile "+name, "#settings/scep", "Delete the profile and create it again. A profile that has issued certificates can’t be deleted; it needs a backup that still has the key.")
	case "discovery-ssh-key":
		return entry("SSH inventory key for "+name, "#discovery", "Replace the key and install the new public key on the host.")
	case "discovery-cert-spotter-token":
		return entry("Access token of the certificate log watch "+name, "#discovery/ct-watches", "Edit the watch and enter the token again.")
	case "heartbeat-url":
		return entry("Address of the heartbeat monitor", "#settings/monitoring", "Enter the address again.")
	case "sign_in_certificate":
		return entry("Certificate of the directory sign-in", "#settings/signin", "Create a new certificate there.")
	case "ldap-bind":
		return entry("Password of the LDAP connection", "#settings/signin", "Enter the password again.")
	case "platform-update-token":
		return entry("Access token of the update source", "#settings/updates", "Enter the token again.")
	case "linux-pkcs12-password":
		return entry("PKCS#12 password of the computer "+name, "#hosts/"+object, "Restore a backup that still has the password.")
	case "worker-pfx-password":
		return entry("Password of a delivery to the computer "+name, "#jobs", "It disappears when the delivery ends.")
	case "internal-ca-key", "console-key":
		return entry("Key of the console certificate or of the CA behind it", "#settings/address", restoreCAHint)
	case store.DeviceClaimKeyPurpose:
		return entry("Key for the connections that tenants share", "#settings/backup", restoreCAHint)
	}
	if strings.HasPrefix(purpose, "notification_") {
		return entry("Credential of the notification channel "+name, "#settings/notifications", "Edit the channel and enter it again.")
	}
	return httpapi.ConversionObject{Label: purpose + " of " + object}
}

const (
	replaceCertificateHint = "Order a replacement and deliver it. Choose Remove from inventory… and then Delete permanently… under Archived certificates."
	reissueHint            = "Choose More → Edit automatic renewal… → Renew now and deliver the new version. For manual signing, prepare a new CSR instead. If it is no longer needed, choose Remove from inventory… and then Delete permanently… under Archived certificates."
	retireCAHint           = "Move its certificates to another CA profile, then choose Retire profile… for the old one."
	restoreCAHint          = "Restore a backup that still has the key."
)

// A version without a key belongs to a requester who kept it, or its key was
// released later. Every other version key must be a tenant secret of the plan.
func splitVersionKeyPlanned(plan store.SplitSecretPlan, v store.Version) bool {
	return v.KeySecretID == "" || v.OrderID != "" && plan[v.KeySecretID] == store.SplitSecretTenant
}

// Store readers use unqualified names. Never compare a TEMP shadow
// against the ID list from main, even on the source connection.
func splitVersionNamesSafe(ctx context.Context, tx *sql.Tx) bool {
	var occupied bool
	return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema)").Scan(&occupied) == nil && !occupied
}

// The caller checks both schemas and the secret ownership plan first.
// Compare the whole history, including expired and restricted versions.
// Check the writer with the source ring before transfer and with the cell
// ring afterwards. No private material enters the plan or the audit log.
func checkSplitVersions(ctx context.Context, source, writer *sql.Tx, plan store.SplitSecretPlan, ring *vault.Vault) bool {
	if ctx == nil || ctx.Err() != nil || source == nil || writer == nil || source == writer || ring == nil || plan == nil {
		return false
	}
	if !splitVersionNamesSafe(ctx, source) || !splitVersionNamesSafe(ctx, writer) {
		return false
	}
	left, err := source.QueryContext(ctx, splitVersionIDs)
	if err != nil {
		return false
	}
	defer left.Close()
	right, err := writer.QueryContext(ctx, splitVersionIDs)
	if err != nil {
		return false
	}
	defer right.Close()
	for left.Next() {
		var a, b string
		if left.Scan(&a) != nil || a == "" || !right.Next() || right.Scan(&b) != nil || a != b {
			return false
		}
		before, err := store.GetVersion(ctx, source, a)
		if err != nil || before.ID != a || before.CertificateID == "" || !splitVersionKeyPlanned(plan, before) {
			return false
		}
		after, err := store.GetVersion(ctx, writer, b)
		if err != nil || before != after || !checkSplitLeaf(ctx, writer, ring, after) {
			return false
		}
	}
	return !right.Next() && left.Err() == nil && right.Err() == nil && ctx.Err() == nil
}

// Check that the certificate is the recorded one and that its key opens and
// belongs to it. This is no trust decision, and an old certificate may be long
// expired. The stored text itself is carried unchanged and never re-encoded.
func checkSplitLeaf(ctx context.Context, tx *sql.Tx, ring *vault.Vault, v store.Version) bool {
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 {
		return false
	}
	leaf := leaves[0]
	if pki.Fingerprint(leaf) != v.Fingerprint {
		return false
	}
	if v.KeySecretID == "" {
		return ctx.Err() == nil
	}
	keys := keystore.Keystore{Vault: ring}
	secret, err := keys.Get(ctx, tx, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	defer secret.Zero()
	if err != nil {
		return false
	}
	key, err := pki.ParsePKCS8(secret)
	return err == nil && pki.KeyMatchesCertificate(key, leaf) == nil && ctx.Err() == nil
}
