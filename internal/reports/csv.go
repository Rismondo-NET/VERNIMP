package reports

import (
	"bytes"
	"encoding/csv"
	"io"
	"strings"
)

func spreadsheetCell(cell string) (string, bool) {
	if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
		return "'" + cell, true
	}
	return cell, false
}

type csvRows struct {
	dst     io.Writer
	buffer  bytes.Buffer
	encoder *csv.Writer
}

// SafeCell keeps a spreadsheet from reading a text value as a formula.
func SafeCell(cell string) string { return complianceCell(cell) }

func newCSV(dst io.Writer) *csvRows {
	out := &csvRows{dst: dst}
	out.encoder = csv.NewWriter(&out.buffer)
	return out
}

func (r *csvRows) write(row []string) error {
	r.buffer.Reset()
	if err := r.encoder.Write(row); err != nil {
		return err
	}
	r.encoder.Flush()
	if err := r.encoder.Error(); err != nil {
		return err
	}
	// Replace only the record delimiter. The encoder's UseCRLF option also
	// normalizes CR and LF within quoted values, changing the actual cells.
	if _, err := r.dst.Write(bytes.TrimSuffix(r.buffer.Bytes(), []byte{'\n'})); err != nil {
		return err
	}
	_, err := io.WriteString(r.dst, "\r\n")
	return err
}
