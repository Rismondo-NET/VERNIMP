package store

import "testing"

func TestAgentConsoleAddressUpgradeStartsEmptyAndPreservesSelection(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 57, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const selected = "https://console.example.test:8443"
	for version, want := range []string{"", selected} {
		if err := db.migrate(ctx); err != nil {
			t.Fatal(err)
		}
		origin, v, err := GetAgentConsoleAddress(ctx, db.SQL())
		if err != nil || v != int64(version) || origin != want {
			t.Fatalf("got %q at version %d, want %q at version %d, error %v", origin, v, want, version, err)
		}
		if version == 0 {
			if _, err := SetAgentConsoleAddress(ctx, db.SQL(), selected); err != nil {
				t.Fatal(err)
			}
		}
	}
}
