package httpauth

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

func TestMapError(t *testing.T) {
	mapped := MapError(fmt.Errorf("wrapped: %w", sdkerr.New(sdkerr.CodeAuthInvalidCredentials, sdkerr.ClassUnauthenticated, "invalid")))
	if mapped.Status != http.StatusUnauthorized || mapped.Code != sdkerr.CodeAuthInvalidCredentials {
		t.Fatalf("mapped=%#v", mapped)
	}
	if mapped.Message != "authentication failed" {
		t.Fatalf("unsafe public message=%q", mapped.Message)
	}
	unknown := MapError(fmt.Errorf("boom"))
	if unknown.Status != http.StatusInternalServerError || unknown.Code != sdkerr.CodeUnknown {
		t.Fatalf("unknown=%#v", unknown)
	}
}
