package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Shared by every tenant at the console edge. Leave at least one place for
// another tenant and never queue a second check of the same CA.
type caAddressTests struct {
	mu     sync.Mutex
	active map[caAddressKey]bool
}

type caAddressKey struct{ tenant, ca string }

func (tests *caAddressTests) start(key caAddressKey) bool {
	tests.mu.Lock()
	defer tests.mu.Unlock()
	if tests.active[key] || len(tests.active) >= 3 {
		return false
	}
	if key.tenant != "" {
		count := 0
		for running := range tests.active {
			if running.tenant == key.tenant {
				count++
			}
		}
		if count >= 2 {
			return false
		}
	}
	if tests.active == nil {
		tests.active = make(map[caAddressKey]bool)
	}
	tests.active[key] = true
	return true
}

func (tests *caAddressTests) finish(key caAddressKey) {
	tests.mu.Lock()
	defer tests.mu.Unlock()
	delete(tests.active, key)
}

func (s *Server) testIssuingAddresses(c *call) (int, any, error) {
	var in issuingca.AddressTest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	tests := &s.console(c).caAddressTests
	key := caAddressKey{s.CellID, c.id()}
	if !tests.start(key) {
		return http.StatusTooManyRequests, map[string]string{"error": "Address tests are busy. Wait for a test to finish, then try again."}, nil
	}
	defer tests.finish(key)
	report, err := s.as(c).TestIssuingAddresses(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(report)
}

// The console downloads the same public DER artifacts over HTTPS. Certificate
// clients fetch the corresponding plain-HTTP paths without a console session.
func (s *Server) downloadIssuingPublication(c *call) (int, any, error) {
	number, extension, _ := strings.Cut(c.r.PathValue("file"), ".")
	generation, err := strconv.Atoi(number)
	if err != nil || generation < 1 || strconv.Itoa(generation) != number {
		return failed(store.ErrNotFound)
	}
	var mediaType string
	switch extension {
	case "crt":
		mediaType = "application/pkix-cert"
	case "crl":
		mediaType = "application/pkix-crl"
	default:
		return failed(store.ErrNotFound)
	}
	id := c.id() + "-g" + number
	der, _, _, err := store.IssuingCAPublication(c.r.Context(), s.db(), id, extension == "crl", s.Service.Clock.Now())
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Content-Disposition", `attachment; filename="`+id+"."+extension+`"`)
	return http.StatusOK, rawBody{contentType: mediaType, data: der}, nil
}
