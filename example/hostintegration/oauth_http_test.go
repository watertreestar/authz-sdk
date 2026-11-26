package hostintegration_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oauthflow/httpadapter"
)

func TestHostOwnedTokenEndpointCodec(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=authorization_code&code=opaque-code&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&code_verifier=verifier"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decoded, err := (httpadapter.Decoder{}).DecodeTokenRequest(request)
	if err != nil || decoded.GrantType != oauthflow.GrantAuthorizationCode {
		t.Fatalf("decode token request: %#v, %v", decoded, err)
	}

	// The host performs client authentication, calls its domain service, and
	// commits state here. The SDK codec owns none of those concerns.
	response := httptest.NewRecorder()
	err = (httpadapter.Writer{}).WriteToken(response, httpadapter.TokenResponse{
		AccessToken: "short-lived-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("insecure token response headers: %#v", response.Header())
	}
}
