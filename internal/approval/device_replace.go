package approval

import (
	"context"
	"database/sql"
	"regexp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The new device of a replacement: what it says it is, the SHA-256 of the public
// key it answered with, and the SHA-256 of every CA certificate that is trusted
// from then on. Without one only that key is.
const (
	DeviceType    = "device"
	DeviceKeyType = "device_key"
	DeviceCAType  = "device_ca"
)

// MaxDeviceCAs is how many CA certificates one device can be trusted by.
const MaxDeviceCAs = 8

var deviceDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkDeviceObjects(ctx context.Context, objects []Ref) error {
	if IsMCP(ctx) {
		return invalid("approve the replacement of a device in the console")
	}
	count := map[string]int{}
	for _, o := range objects {
		count[o.Type]++
		if o.Type == DeviceType && (o.ID == "" || len(o.ID) > 300) || (o.Type == DeviceKeyType || o.Type == DeviceCAType) && !deviceDigest.MatchString(o.ID) {
			return invalid("name the device and its key as in the check of the replacement")
		}
	}
	if count["connection_profile"] != 1 || count[DeviceType] != 1 || count[DeviceKeyType] != 1 ||
		count[DeviceCAType] > MaxDeviceCAs || len(objects) != 3+count[DeviceCAType]+count["binding"] {
		return invalid("the replacement of a device is approved for one connection, the new device, its key, the CA certificates it is trusted by and the places")
	}
	return nil
}

// EndUnused revokes the unused single-use approvals that name one of objects.
// They were given for a device that is not there any more.
func (s *Service) EndUnused(ctx context.Context, tx *sql.Tx, actor string, objects []Ref) error {
	list, err := s.active(ctx, tx)
	if err != nil {
		return err
	}
	for _, a := range list {
		if a.Kind != SingleUse || !slices.ContainsFunc(a.Objects, func(o Ref) bool { return slices.Contains(objects, o) }) {
			continue
		}
		if err := s.revoke(ctx, tx, actor, a.ID, false); err != nil {
			return err
		}
	}
	return nil
}

// GrantFirstDelivery approves the first delivery to a replaced device. The
// administrator named the device and the places in the approval that was spent
// in the same transaction. Nothing is given where a standing approval covers
// the delivery, or where it needs a decision that approval did not contain.
func (s *Service) GrantFirstDelivery(ctx context.Context, tx *sql.Tx, actor, reason string, sc, first Scope) error {
	n, err := s.Need(ctx, tx, sc)
	if err != nil || n.Required != "standing_or_single_use" || n.Covered() {
		return err
	}
	return s.insert(ctx, tx, Approval{ID: store.NewID("apv"), Kind: SingleUse, State: StateActive, Action: ActionFirstDelivery, CertificateID: first.Certificate,
		BindingIDs: first.Bindings, Objects: first.Named(), Reason: reason, CreatedBy: actor, Created: s.Clock.Now()}, noCAPolicy)
}
