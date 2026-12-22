package linuxservices

import "reflect"

// numericOwner reads Uid and Gid of a Unix stat result. Reflection keeps this
// package, and with it every parser test, identical on all platforms.
func numericOwner(sys any) (int, int, bool) {
	v := reflect.ValueOf(sys)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return 0, 0, false
	}
	uid, gid := v.Elem().FieldByName("Uid"), v.Elem().FieldByName("Gid")
	if !uid.IsValid() || !gid.IsValid() || !uid.CanUint() || !gid.CanUint() {
		return 0, 0, false
	}
	return int(uid.Uint()), int(gid.Uint()), true
}
