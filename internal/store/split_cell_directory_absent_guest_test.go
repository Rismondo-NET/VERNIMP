package store

import "testing"

func TestCheckSplitCellDirectoryAbsentGuest(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
		retired     bool
		want        error
	}{
		{"disabled", "", false, ErrConflict},
		// Only the disposable fixture writer can manufacture a retired row
		// retaining a subject forbidden by the shipped CHECK.
		{"retired-pair-drift", `PRAGMA ignore_check_constraints=ON;
			UPDATE users SET retired=1 WHERE username='fixture:first';
			PRAGMA ignore_check_constraints=OFF`, true, ErrConflict},
		// A detached account is not evidence of a current pair. Absence
		// under a new ID cannot establish that the guest was never here.
		{"retired-detached", `UPDATE users SET retired=1,idp_tenant='',idp_subject='' WHERE username='fixture:first'`, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := cellDirectoryBinding("viewer")
			db, _ := cellDirectoryFixture(t, owner, true)
			if tc.setup != "" {
				migrationFixtures(t, db, tc.setup)
			}
			guest := owner
			guest.UserID, guest.UserRole = NewID("usr"), ""
			tx := splitUsersReader(t, db)
			issuer, subject := owner.IDPTenant, owner.IDPSubject
			if tc.want == nil {
				issuer, subject = "", ""
			}
			if !inactiveCheck(t.Context(), tx, `SELECT NOT EXISTS(SELECT 1 FROM users WHERE id=?1)
				AND EXISTS(SELECT 1 FROM users WHERE id=?2 AND disabled=1 AND retired=?3
					AND idp_tenant=?4 AND idp_subject=?5)`, guest.UserID, owner.UserID, tc.retired, issuer, subject) {
				t.Fatal("unexpected guest or existing projection fixture")
			}
			otherIssuer := guest
			otherIssuer.IDPTenant = directoryGroup
			checkCellAbsent(t, tx, otherIssuer, nil)
			checkCellAbsent(t, tx, guest, tc.want)
		})
	}
}
