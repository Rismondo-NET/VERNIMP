package retention

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSSHFileKeepsSighting(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
 INSERT INTO discovery_sources(id,kind,name) VALUES('ssh_files','ssh_files','Files');
 INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
 VALUES('current','ssh_files','one','localhost',0,'ssh-file','fp','spki','{}','',1,1),
 ('history','ssh_files','two','localhost',0,'ssh-file','fp','spki','{}','',1,1);
 INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES('s','h','discovery-ssh-key',1,x'',x'',0);
 INSERT INTO discovery_ssh_hosts(id,settings,public_key,key_secret_id,revision) VALUES('h','{}','','s',1);
 INSERT INTO discovery_ssh_files(host_id,path,sighting_id) VALUES('h','/cert.pem','current');`)
		if err != nil {
			return err
		}
		return deleteSightings(ctx, tx, "fp", "")
	})
	if err != nil {
		t.Fatal(err)
	}
	var kept string
	if err := db.SQL().QueryRowContext(ctx, "SELECT coalesce(group_concat(id),'') FROM discovery_sightings").Scan(&kept); err != nil || kept != "current" {
		t.Fatalf("kept %q, want current (%v)", kept, err)
	}
}
