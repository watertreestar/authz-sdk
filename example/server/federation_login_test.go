package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/watertreestar/authz-sdk/federation/oidcclient"
	"golang.org/x/oauth2"
)

func TestExternalOIDCSession(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(nil)
	issuer := "https://" + upstream.Listener.Addr().String()
	var nonce, verifier string
	var exchanges int
	var mode string
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "external"))
	if err != nil {
		t.Fatal(err)
	}
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			// A standard third-party JWK with no use/alg: intentionally not the
			// strict local SDK JWKS profile.
			writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "external"}}})
		case "/token":
			exchanges++
			_ = r.ParseForm()
			if oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != verifier {
				t.Error("missing or incorrect PKCE")
			}
			now := time.Now().Unix()
			claims := map[string]any{"iss": issuer, "sub": "external-user", "aud": []string{"rp", "other-api"}, "azp": "rp", "iat": now, "exp": now + 300, "nonce": nonce, "auth_time": now, "email": "alice@example.test", "email_verified": true, "groups": []string{"admin"}, "custom_object": map[string]any{"allowed": true}}
			switch mode {
			case "nonce":
				claims["nonce"] = "wrong"
			case "audience":
				claims["aud"] = []string{"wrong"}
			case "azp":
				claims["azp"] = "wrong"
			case "expired":
				claims["exp"] = now - 60
			case "issuer":
				claims["iss"] = "https://wrong.example"
			}
			data, _ := json.Marshal(claims)
			signed, _ := signer.Sign(data)
			raw, _ := signed.CompactSerialize()
			if mode == "signature" {
				raw = raw[:len(raw)-10] + "xxxxxxxxxx"
			}
			writeJSON(w, 200, map[string]any{"access_token": "upstream-secret", "token_type": "Bearer", "id_token": raw})
		default:
			http.NotFound(w, r)
		}
	})
	upstream.StartTLS()
	defer upstream.Close()
	local := httptest.NewUnstartedServer(nil)
	h, err := New("https://" + local.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	err = h.ConfigureExternalOIDC(context.Background(), oidcclient.Config{Issuer: issuer, ClientID: "rp", ClientSecret: "secret", RedirectURI: h.issuerURL + "/federation/oidc/callback", HTTPClient: upstream.Client()})
	if err != nil {
		t.Fatal(err)
	}
	local.Config.Handler = h
	local.StartTLS()
	defer local.Close()
	browser := local.Client()
	browser.Jar, _ = cookiejar.New(nil)
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path string, origin bool) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, local.URL+path, nil)
		if origin {
			req.Header.Set("Origin", local.URL)
		}
		res, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		return res
	}
	begin := func() string {
		t.Helper()
		res := request("GET", "/federation/oidc/login", false)
		if res.StatusCode != 302 {
			t.Fatalf("begin: %d", res.StatusCode)
		}
		target, _ := url.Parse(res.Header.Get("Location"))
		q := target.Query()
		nonce, verifier = q.Get("nonce"), q.Get("code_challenge")
		if nonce == "" || q.Get("code_challenge_method") != "S256" {
			t.Fatal("missing nonce/PKCE")
		}
		return "/federation/oidc/callback?code=code&state=" + url.QueryEscape(q.Get("state"))
	}
	for _, invalid := range []string{"nonce", "audience", "azp", "expired", "issuer", "signature"} {
		t.Run(invalid, func(t *testing.T) {
			mode = invalid
			res := request("GET", begin(), false)
			if res.StatusCode != 401 {
				t.Fatalf("invalid token accepted: %d", res.StatusCode)
			}
			if len(h.DB.domains.Sessions.Records) != 0 || len(h.DB.domains.Federation.Identities) != 0 {
				t.Fatal("invalid token published state")
			}
		})
	}
	mode = ""
	t.Run("state checked before exchange", func(t *testing.T) {
		path := begin()
		before := exchanges
		res := request("GET", path+"wrong", false)
		if res.StatusCode != 401 || exchanges != before {
			t.Fatal("invalid state exchanged")
		}
	})
	t.Run("commit rollback", func(t *testing.T) {
		path := begin()
		h.DB.FailCommit()
		res := request("GET", path, false)
		if res.StatusCode != 503 || len(h.DB.domains.Sessions.Records) != 0 || len(h.DB.domains.Federation.Identities) != 0 {
			t.Fatal("partial commit")
		}
		for _, cookie := range res.Cookies() {
			if cookie.Name == federationCookie && cookie.MaxAge > 0 {
				t.Fatal("uncommitted cookie")
			}
		}
	})
	path := begin()
	res := request("GET", path, false)
	if res.StatusCode != 303 {
		data, _ := io.ReadAll(res.Body)
		t.Fatalf("callback: %d %s", res.StatusCode, data)
	}
	for _, cookie := range res.Cookies() {
		if cookie.Name == federationCookie && (!cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode) {
			t.Fatal("unsafe cookie")
		}
	}
	res = request("GET", "/federation/session", false)
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(data), "federated-") || strings.Contains(string(data), "upstream-secret") {
		t.Fatalf("session: %d %s", res.StatusCode, data)
	}
	if request("GET", path, false).StatusCode != 400 {
		t.Fatal("callback replay accepted")
	}
	if request("POST", "/federation/logout", false).StatusCode != 403 {
		t.Fatal("logout CSRF accepted")
	}
	if request("POST", "/federation/logout", true).StatusCode != 204 {
		t.Fatal("logout failed")
	}
	if request("GET", "/federation/session", false).StatusCode != 401 {
		t.Fatal("logged out session accepted")
	}
	// A new upstream login reuses the local account, but gets a fresh session.
	if request("GET", begin(), false).StatusCode != 303 {
		t.Fatal("second login failed")
	}
	if len(h.DB.domains.Federation.Identities) != 1 || len(h.DB.domains.Sessions.Records) != 2 {
		t.Fatal("identity not reused")
	}
	h.DB.domains.Federation.Identities[0].Status = "disabled"
	if request("GET", "/federation/session", false).StatusCode != 401 {
		t.Fatal("disabled identity accepted")
	}
}
