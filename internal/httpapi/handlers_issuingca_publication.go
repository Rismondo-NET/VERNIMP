package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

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
