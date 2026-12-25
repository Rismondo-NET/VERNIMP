package approval

import (
	"slices"
	"strconv"
)

const (
	// DefaultEnrollmentDays is how long an enrollment grant lasts unless an
	// administrator chooses another time.
	DefaultEnrollmentDays = 90
	// MaxEnrollmentDays is the limit of every period in VERNIMP. A grant always
	// has an end.
	MaxEnrollmentDays = 36500
	// EnrollmentDaysType is the object that names how many days a grant lasts.
	// Only an approval for more days than the default has it, so whoever approves
	// a long time has seen it. An approval without it covers the default at most.
	EnrollmentDaysType = "enrollment_days"
)

// enrollmentGrants are the actions that open an enrollment for some time.
var enrollmentGrants = []string{ActionACMEEAB, ActionACMERenewGrant, ActionSCEPGrant}

// EnrollmentDays returns the length of an enrollment grant. Zero is the default.
func EnrollmentDays(days int) (int, error) {
	if days == 0 {
		return DefaultEnrollmentDays, nil
	}
	if days < 1 || days > MaxEnrollmentDays {
		return 0, invalid("an enrollment grant lasts between 1 and %d days", MaxEnrollmentDays)
	}
	return days, nil
}

func enrollmentDaysRef(days int) string {
	if days <= DefaultEnrollmentDays {
		return ""
	}
	return strconv.Itoa(days)
}

func validEnrollmentDays(id string) bool {
	days, err := strconv.Atoi(id)
	return err == nil && days <= MaxEnrollmentDays && enrollmentDaysRef(days) == id
}

// withoutEnrollmentDays returns what an approval names besides the length of
// the grant.
func withoutEnrollmentDays(objects []Ref) []Ref {
	i := slices.IndexFunc(objects, func(r Ref) bool { return r.Type == EnrollmentDaysType })
	if i < 0 {
		return objects
	}
	return slices.Delete(slices.Clone(objects), i, i+1)
}

func namesOneACMEProfile(objects []Ref) bool {
	objects = withoutEnrollmentDays(objects)
	return len(objects) == 1 && objects[0].Type == "acme_profile"
}
