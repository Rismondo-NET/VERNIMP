package httpapi

import (
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestApprovalLabelsFollowVisibleViews(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock}
	// Each resource type deliberately shares IDs with the other tables.
	_, err := s.db().ExecContext(t.Context(), `INSERT INTO approvals
		(id,kind,state,action,objects,created_by,created_ms,expires_ms,reason,used_by,used_ms) VALUES
		('visible','single_use','used','initialize_binding',
		'[{"type":"certificate","id":"0"},{"type":"consumer","id":"0"},{"type":"binding","id":"0"},{"type":"version","id":"0-1"},{"type":"ca_profile","id":"ca"}]',
		'operator',1,2,'Private note','binding:1',1),
		('hidden','single_use','used','issue','[{"type":"certificate","id":"1"}]','operator',1,2,'','',1)`)
	if err != nil {
		t.Fatal(err)
	}
	load := func(user store.User) ([]approvalView, map[string]string) {
		t.Helper()
		ctx := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Role(user.Role), Teams: user.TeamGrants})
		req := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/approvals", nil)
		status, result, err := s.listApprovals(&call{r: req, user: user})
		if status != 200 || err != nil {
			t.Fatalf("list approvals: %d %v", status, err)
		}
		body := result.(map[string]any)
		return body["approvals"].([]approvalView), body["objectLabels"].(map[string]string)
	}
	views, labels := load(store.User{Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	want := map[string]string{"certificate:0": "Cert 7", "consumer:0": "0", "binding:0": "0: sample"}
	if len(views) != 1 || views[0].ID != "visible" || views[0].Reason != "" || views[0].CreatedBy != "" || views[0].UsedBy != "" || !reflect.DeepEqual(labels, want) {
		t.Fatalf("team approvals = %+v, labels = %v", views, labels)
	}
	views, labels = load(store.User{Role: string(authz.Viewer)})
	if len(views) != 2 || labels["binding:1"] != "1: sample" || labels["ca_profile:ca"] != "Sample" || labels["version:0-1"] != "Cert 7, version 2" {
		t.Fatalf("global approvals = %+v, labels = %v", views, labels)
	}
}

func TestApprovalLabelsStandingAndMissing(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	labels, err := s.approvalLabels(t.Context(), []approvalView{{
		CertificateID: "0", CAProfileID: "ca", BindingIDs: []string{"0", "removed"}, EnrollmentAgentIDs: []string{"agent"},
		Objects: []approval.Ref{{Type: "deployment", ID: "0"}, {Type: "worker_host", ID: "host"}},
	}}, map[string]string{"host": "web.example.test", "agent": "ca-agent.example.test", "other": "Unrelated"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"certificate:0": "Cert 7", "ca_profile:ca": "Sample", "binding:0": "0: sample",
		"deployment:0": "Cert 7 → 0", "worker_host:host": "web.example.test", "worker_host:agent": "ca-agent.example.test"}
	if !reflect.DeepEqual(labels, want) {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
}

func TestApprovalLabelsRecheckBothOwners(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 2)
	// Simulate the consumer moving to another team after the visibility check.
	if _, err := s.db().ExecContext(t.Context(), `UPDATE consumers SET owner_team_id='b' WHERE id='0'`); err != nil {
		t.Fatal(err)
	}
	ctx := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	labels, err := s.approvalLabels(ctx, []approvalView{{
		CertificateID: "0", BindingIDs: []string{"0"},
		Objects: []approval.Ref{{Type: "deployment", ID: "0"}, {Type: "consumer", ID: "0"}},
	}}, nil)
	if err != nil || !reflect.DeepEqual(labels, map[string]string{"certificate:0": "Cert 7"}) {
		t.Fatalf("labels after team change = %v, error = %v", labels, err)
	}
}
