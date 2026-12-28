package notify

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
)

func TestReportFitsCountsTheWholeMail(t *testing.T) {
	const part = 100 << 10
	files := []customer.File{{Kind: customer.PDF, Data: make([]byte, reportLimit-2*part)}, {Kind: customer.Page, Data: make([]byte, reportLimit)}}
	long := strings.Repeat("a", part)
	for name, tc := range map[string]struct {
		mail customer.Mail
		fits bool
	}{"files": {customer.Mail{}, true}, "at the limit": {customer.Mail{Text: long, HTML: long}, true}, "text": {customer.Mail{Text: long + "a", HTML: long}, false}, "HTML with its logo": {customer.Mail{Text: long, HTML: long + "a"}, false}} {
		if got := ReportFits(customer.Copy{Mail: tc.mail, Files: files}); got != tc.fits {
			t.Errorf("%s: %t", name, got)
		}
	}
}
