package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// leafFor is a certificate for these purposes. Its key is thrown away.
func leafFor(t testing.TB, change func(*x509.Certificate), uses ...x509.ExtKeyUsage) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device.example.test"}, NotAfter: time.Unix(4e9, 0), BasicConstraintsValid: true, ExtKeyUsage: uses}
	if change != nil {
		change(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// deviceServer has servers certificates of systems and devices enrolled ones, of
// two SCEP profiles and one EST profile. Of 100 devices, 85 are in order, 6 end
// within the notice without a renewal, 6 ended, and 3 have a withheld renewal.
func deviceServer(t testing.TB, servers, devices int) *Server {
	t.Helper()
	s := largeServer(t, servers, 20, 0, 0)
	s.Clock = s.Service.Clock
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE ca_profiles SET source='vernimp'`)
	run(t, s, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES
		('phones','Phones','ca','lab','{"protocol":"scep","authorization":"intune"}','',0,0),
		('laptops','Laptops','ca','lab','{"authorization":"static","allowRenewal":true,"renewalDays":20}','',0,0),
		('switches','Switches','ca','lab','{"protocol":"est","authorization":"static","allowRenewal":true,"renewalDays":20}','',0,0)`)
	const count = `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<?1-1), d AS (SELECT i,printf('dev%05d',i) id,CASE i%3 WHEN 0 THEN 'phones' WHEN 1 THEN 'laptops' ELSE 'switches' END profile,
		CASE WHEN i%100<85 THEN 200 WHEN i%100<91 THEN 5 WHEN i%100<97 THEN -4 ELSE 100 END ends FROM n) `
	run(t, s, count+`INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,paused,created_ms)
		SELECT id,'device-'||i||'.example.test ('||id||')',json_array('device-'||i||'.example.test'),'ca','lab','ecdsa-p256',0,1,0 FROM d`, devices)
	run(t, s, count+`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		SELECT 'v'||id,id,'o'||id,?2,'','','f'||id,?3+(ends-365)*86400000,?3+ends*86400000,'5'||i,?3+(ends-365)*86400000 FROM d`, devices, leafFor(t, nil, x509.ExtKeyUsageClientAuth), store.Ms(now))
	run(t, s, count+`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
		SELECT 'r'||id,profile,id,'19',id,id,'{}','ecdsa-p256','issued',id,'v'||id,0,0 FROM d`, devices)
	run(t, s, count+`INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms,renewal_evidence)
		SELECT 'a'||id,'certificate',id,'expiring','open','Synthetic',?2,?2,json_object('ended',json(CASE WHEN ends<0 THEN 'true' ELSE 'false' END),'deviceRenewal',CASE profile WHEN 'phones' THEN 'intune' WHEN 'laptops' THEN 'scep' ELSE 'est' END,'scepProfileId',profile) FROM d WHERE ends<6`, devices, store.Ms(now))
	run(t, s, count+`INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms,renewal_evidence)
		SELECT 'w'||id,'certificate',id,'scep_acme_withheld','open','Synthetic',?2,?2,'{}' FROM d WHERE i%100>=97`, devices, store.Ms(now))
	// The renewal exists, and the device did not get it.
	run(t, s, count+`INSERT INTO acme_orders(id,job_id,certificate_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		SELECT 'uo'||id,'uj'||id,id,'ca','valid','',?2,?2 FROM d WHERE i%100>=97`, devices, store.Ms(now))
	run(t, s, count+`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		SELECT 'u'||id,id,'uo'||id,?2,'','','uf'||id,?3,?3+365*86400000,'6'||i,?3 FROM d WHERE i%100>=97`, devices, leafFor(t, nil, x509.ExtKeyUsageClientAuth), store.Ms(now))
	run(t, s, count+`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,job_id,created_ms,updated_ms)
		SELECT 'ur'||id,profile,'u'||id,'17','u'||id,'u'||id,'{}','ecdsa-p256','refused',id,'uj'||id,1,1 FROM d WHERE i%100>=97`, devices)
	return s
}
