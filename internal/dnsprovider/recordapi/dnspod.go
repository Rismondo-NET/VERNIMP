package recordapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// DNSPod uses the international Tencent Cloud API, version 2021-03-23.
// https://www.tencentcloud.com/document/api/1157/53854
// https://www.tencentcloud.com/document/api/1157/51290
// https://www.tencentcloud.com/document/api/1157/49041
// https://www.tencentcloud.com/document/api/1157/49039
func DNSPod() dnsprovider.Definition { return dnsPod().definition() }

func dnsPod() service {
	return service{
		id: "dnspod", name: "DNSPod (Tencent Cloud)", hosts: []string{"dnspod.intl.tencentcloudapi.com"},
		fields: []dnsprovider.Field{
			{Name: "secret_id", Description: "Tencent Cloud SecretId", Required: true},
			{Name: "secret_key", Description: "Tencent Cloud SecretKey", Required: true, Secret: true, Hint: "Use a CAM user that can list domains and list, create and delete records in the validation zones."},
		},
		help: "During cleanup, VERNIMP deletes every enabled TXT record on the default line with exactly the challenge name and value.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/")
			c.authorize = func(_ context.Context, r *http.Request, body []byte) error {
				now := c.now().UTC()
				r.Header.Set("Content-Type", "application/json; charset=utf-8")
				r.Header.Set("X-TC-Version", "2021-03-23")
				r.Header.Set("X-TC-Timestamp", strconv.FormatInt(now.Unix(), 10))
				r.Header.Set("Authorization", tc3("dnspod", r.URL.Host, s.cred["secret_id"], s.cred["secret_key"], now, body))
				return nil
			}
			return &podAPI{c}, nil
		},
	}
}

// https://www-sg.tencentcloud.com/document/product/267/37447
func tc3(service, host, id, key string, now time.Time, body []byte) string {
	sign := func(key []byte, s string) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(s))
		return mac.Sum(nil)
	}
	date := now.UTC().Format(time.DateOnly)
	scope := date + "/" + service + "/tc3_request"
	canonical := fmt.Sprintf("POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:%s\n\ncontent-type;host\n%x", host, sha256.Sum256(body))
	message := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%x", now.Unix(), scope, sha256.Sum256([]byte(canonical)))
	signing := sign(sign(sign([]byte("TC3"+key), date), service), "tc3_request")
	return "TC3-HMAC-SHA256 Credential=" + id + "/" + scope + ", SignedHeaders=content-type;host, Signature=" + hex.EncodeToString(sign(signing, message))
}

type podAPI struct{ *conn }
type podReply struct {
	RequestID       string
	Error           *struct{ Code string }
	DomainCountInfo struct{ AllTotal *int }
	DomainList      []struct{ Name, Punycode string }
	RecordCountInfo struct{ TotalCount, ListCount *int }
	RecordList      []struct {
		RecordID                   uint64
		Name, Type, Status, LineID string
		Value                      *string
	}
}

// Tencent returns service errors inside Response even on HTTP 200.
// https://www.tencentcloud.com/document/api/1157/49044
func (a *podAPI) ask(ctx context.Context, action string, params map[string]any, reads bool) (podReply, error) {
	var wire struct{ Response podReply }
	_, err := a.do(ctx, call{method: http.MethodPost, header: http.Header{"X-Tc-Action": {action}}, body: params, reads: reads, out: &wire})
	if err != nil {
		return podReply{}, err
	}
	out := wire.Response
	if out.Error != nil {
		switch out.Error.Code {
		case "FailedOperation.LoginFailed", "FailedOperation.LoginAreaNotAllowed":
			return out, a.rejected()
		case "OperationDenied.NoPermissionToOperateDomain", "OperationDenied.AccessDenied", "OperationDenied.DomainOwnerAllowedOnly", "OperationDenied.NotAdmin", "OperationDenied.NotAgent", "OperationDenied.NotManagedUser", "FailedOperation.NotDomainOwner":
			return out, a.fail(remote.Unauthorized, cause.DNSProviderAuth, "the account lacks permission for this operation")
		case "InvalidParameter.OperateFailed":
			// Documented as "try again later" in spite of its name.
			if reads {
				return out, a.fail(remote.Retryable, cause.DNSProviderUnavailable, "the API reported a temporary failure")
			}
			return out, a.unconfirmed()
		}
		code, _, _ := strings.Cut(out.Error.Code, ".")
		switch code {
		case "AuthFailure", "UnauthorizedOperation":
			return out, a.rejected()
		case "RequestLimitExceeded":
			return out, a.fail(remote.RateLimited, cause.DNSProviderThrottled, "the API request limit was reached")
		case "InvalidParameter", "InvalidParameterValue", "LimitExceeded", "UnsupportedOperation":
			return out, a.refused("the API refused the record request")
		}
	} else if out.RequestID != "" {
		return out, nil
	}
	if !reads {
		return out, a.fail(remote.Unknown, cause.DNSWriteUnknown, "the API did not confirm the change")
	}
	return out, a.invalid()
}

func (a *podAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	names := zoneNames{}
	t := tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		out, err := a.ask(ctx, "DescribeDomainList", map[string]any{"Offset": t.seen, "Limit": 100}, true)
		if err != nil {
			return false, err
		}
		if out.DomainCountInfo.AllTotal == nil || out.DomainList == nil {
			return false, a.invalid()
		}
		for _, d := range out.DomainList {
			name := d.Punycode
			if name == "" {
				name = d.Name
			}
			if !names.accept(name) {
				return false, a.invalid()
			}
			zones = append(zones, hosted{name: name})
		}
		return t.last(page, len(out.DomainList), *out.DomainCountInfo.AllTotal)
	})
	if err != nil {
		return hosted{}, false, err
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *podAPI) list(ctx context.Context, o owner) ([]entry, error) {
	ids := recordIDs{}
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		out, err := a.ask(ctx, "DescribeRecordList", map[string]any{"Domain": o.zone.name, "Offset": t.seen, "Limit": 100}, true)
		// NoDataOfRecord means an empty listing only at the first offset.
		if page == 1 && out.Error != nil && out.Error.Code == "ResourceNotFound.NoDataOfRecord" &&
			out.RequestID != "" && len(out.RecordList) == 0 && out.RecordCountInfo.TotalCount == nil {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if out.RecordCountInfo.TotalCount == nil || out.RecordList == nil {
			return false, a.invalid()
		}
		if count := out.RecordCountInfo.ListCount; count != nil && *count != len(out.RecordList) {
			return false, a.invalid()
		}
		for _, r := range out.RecordList {
			target := r.Type == "TXT" && o.relative(r.Name)
			if !ids.accept(r.RecordID, target, r.Value) {
				return false, a.invalid()
			}
			if r.Name == "" || r.Type == "" {
				return false, a.invalid()
			}
			if target {
				if r.LineID == "" || (r.Status != "ENABLE" && r.Status != "DISABLE") {
					return false, a.invalid()
				}
				if r.LineID == "0" && r.Status == "ENABLE" {
					l.add(identifier(strconv.FormatUint(r.RecordID, 10)), *r.Value)
				}
			}
		}
		return t.last(page, len(out.RecordList), *out.RecordCountInfo.TotalCount)
	})
	return l.result(err)
}

func (a *podAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	out, err := a.ask(ctx, "CreateRecord", map[string]any{
		"Domain": o.zone.name, "SubDomain": o.name, "RecordType": "TXT",
		"RecordLine": "Default", "RecordLineId": "0", "Value": value,
	}, false)
	// The existing record might be our earlier write. Let Present wait for
	// the exact value to appear before deciding.
	if out.Error != nil && out.Error.Code == "InvalidParameter.DomainRecordExist" {
		return a.unconfirmed()
	}
	return err
}

func (a *podAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	id, err := strconv.ParseUint(e.id, 10, 64)
	if err != nil || id == 0 {
		return a.invalid()
	}
	out, err := a.ask(ctx, "DeleteRecord", map[string]any{"Domain": o.zone.name, "RecordId": id}, false)
	if out.Error != nil && out.Error.Code == "InvalidParameter.RecordIdInvalid" {
		return errGone
	}
	return err
}
