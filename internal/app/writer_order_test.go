package app

import (
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestMain(m *testing.M) {
	store.CheckWriterOrder()
	os.Exit(m.Run())
}
