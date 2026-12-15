package reports

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
)

func TestComplianceCSVCells(t *testing.T) {
	values := []string{"=1+2", "+1", "-1", "@test", "\ttest", "\rname", "\nline", "  =1", "\u200b+2", "\ufeff@item", "＝1", " ＋1", "－5", "＠name"}
	report := ComplianceReport{}
	for _, value := range values {
		report.Rows = append(report.Rows, ComplianceRow{Name: value, Consumer: "Équipe, \"A\"\nsecond line", Binding: value})
	}
	var out bytes.Buffer
	if err := report.WriteCSV(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.String(), "\r\n") {
		t.Fatal("missing CRLF record ending")
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != len(values)+1 || len(rows[0]) != 19 {
		t.Fatalf("CSV shape: %v %v", rows, err)
	}
	for i, value := range values {
		row := rows[i+1]
		if row[2] != "'"+value || row[10] != "'"+value || row[9] != report.Rows[i].Consumer {
			t.Errorf("bad CSV cells for %q: %v", value, row)
		}
	}
}

type interruptedCSV struct{ bytes.Buffer }

func (w *interruptedCSV) Write(p []byte) (int, error) {
	if w.Len() > 0 {
		return 0, errors.New("interrupted")
	}
	return w.Buffer.Write(p)
}

func TestComplianceCSVPropagatesInterruptedWrite(t *testing.T) {
	report := ComplianceReport{Rows: []ComplianceRow{{ID: "test"}}}
	if err := report.WriteCSV(&interruptedCSV{}); err == nil {
		t.Fatal("incomplete export reported success")
	}
}
