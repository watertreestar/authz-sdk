package server_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	oidchost "github.com/watertreestar/authz-sdk/example/server"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/oidc"
)

type env struct {
	server   *httptest.Server
	host     *oidchost.Host
	browser  *http.Client
	machine  *http.Client
	metadata oidc.Metadata
}

func start(t *testing.T) *env {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	// Reserve listener first so issuer is the actual HTTPS origin.
	issuer := "https://" + server.Listener.Addr().String()
	host, err := oidchost.New(issuer)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = host
	server.StartTLS()
	t.Cleanup(server.Close)
	jar, _ := cookiejar.New(nil)
	browser := server.Client()
	browser.Jar = jar
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	machine := server.Client()
	machine.CheckRedirect = browser.CheckRedirect
	e := &env{server: server, host: host, browser: browser, machine: machine}
	res := e.request(t, machine, "GET", issuer+"/.well-known/openid-configuration", nil, "", "")
	decode(t, res, &e.metadata, 200)
	if err := e.metadata.Validate(); err != nil {
		t.Fatal(err)
	}
	return e
}
func (e *env) request(t *testing.T, c *http.Client, method, endpoint string, form url.Values, user, password string) *http.Response {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}
func decode(t *testing.T, r *http.Response, v any, status int) {
	t.Helper()
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != status {
		t.Fatalf("status=%d want=%d body=%s", r.StatusCode, status, data)
	}
	if v != nil && json.Unmarshal(data, v) != nil {
		t.Fatalf("invalid json: %s", data)
	}
}
func (e *env) login(t *testing.T) {
	res := e.request(t, e.browser, "POST", e.server.URL+"/login", nil, "alice", "alice-password")
	decode(t, res, nil, 204)
}
func (e *env) code(t *testing.T) (string, string) {
	t.Helper()
	e.login(t)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {oidchost.ClientID}, "redirect_uri": {oidchost.RedirectURI}, "response_type": {"code"}, "scope": {"openid profile email"}, "state": {" state & value "}, "nonce": {" nonce value "}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "consent": {"approve"}}
	res := e.request(t, e.browser, "GET", e.metadata.AuthorizationEndpoint+"?"+q.Encode(), nil, "", "")
	defer res.Body.Close()
	if res.StatusCode != 302 {
		data, _ := io.ReadAll(res.Body)
		t.Fatalf("authorize %d %s", res.StatusCode, data)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != q.Get("state") || u.Scheme+"://"+u.Host+u.Path != oidchost.RedirectURI {
		t.Fatal("callback binding")
	}
	return u.Query().Get("code"), verifier
}
func tokenForm(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {oidchost.RedirectURI}}
}

type tokens struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
	Type   string `json:"token_type"`
}

func (e *env) exchange(t *testing.T, code, verifier string) tokens {
	var out tokens
	res := e.request(t, e.machine, "POST", e.metadata.TokenEndpoint, tokenForm(code, verifier), oidchost.ClientID, oidchost.ClientSecret)
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("token cache")
	}
	decode(t, res, &out, 200)
	return out
}
func (e *env) userinfo(t *testing.T, raw string, status int) map[string]any {
	req, _ := http.NewRequest("GET", e.metadata.UserInfoEndpoint, nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	res, err := e.machine.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	decode(t, res, &out, status)
	return out
}
func (e *env) introspect(t *testing.T, raw string) oidc.TokenInfo {
	res := e.request(t, e.machine, "POST", e.metadata.IntrospectionEndpoint, url.Values{"token": {raw}}, oidchost.ClientID, oidchost.ClientSecret)
	var out oidc.TokenInfo
	decode(t, res, &out, 200)
	return out
}
func (e *env) logout(t *testing.T, id, redirect string) *http.Response {
	return e.request(t, e.browser, "POST", e.metadata.EndSessionEndpoint, url.Values{"id_token_hint": {id}, "client_id": {oidchost.ClientID}, "post_logout_redirect_uri": {redirect}, "state": {" logout & state "}}, "", "")
}

func TestHTTPSOIDCEndToEnd(t *testing.T) {
	e := start(t)
	code, pv := e.code(t)
	// Invalid client and PKCE cannot consume the code.
	decode(t, e.request(t, e.machine, "POST", e.metadata.TokenEndpoint, tokenForm(code, pv), oidchost.ClientID, "wrong"), nil, 401)
	decode(t, e.request(t, e.machine, "POST", e.metadata.TokenEndpoint, tokenForm(code, strings.Repeat("x", 43)), oidchost.ClientID, oidchost.ClientSecret), nil, 400)
	tok := e.exchange(t, code, pv)
	if tok.Access == "" || tok.ID == "" || tok.Type != "Bearer" {
		t.Fatal("token response")
	}
	decode(t, e.request(t, e.machine, "POST", e.metadata.TokenEndpoint, tokenForm(code, pv), oidchost.ClientID, oidchost.ClientSecret), nil, 400)
	// Client obtains keys via advertised HTTPS URL, not internal key provider.
	res := e.request(t, e.machine, "GET", e.metadata.JWKSURI, nil, "", "")
	data, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	set, err := jose.ParseJWKS(data)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: e.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmRS256}, Keys: oidchost.PublicKeysResolver{Issuer: e.metadata.Issuer, Set: set, Now: time.Now()}, MaxTokenTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.VerifyIDToken(context.Background(), tok.ID, jose.IDTokenValidation{ClientID: oidchost.ClientID, Nonce: " nonce value "})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyIDToken(context.Background(), tok.ID, jose.IDTokenValidation{ClientID: oidchost.ClientID, Nonce: "wrong"}); err == nil {
		t.Fatal("nonce mismatch accepted")
	}
	ui := e.userinfo(t, tok.Access, 200)
	if ui["sub"] != claims.Subject || ui["email"] != "alice@example.test" || ui["password"] != nil {
		t.Fatal(ui)
	}
	e.userinfo(t, tok.ID, 401)
	if !e.introspect(t, tok.Access).Active {
		t.Fatal("not active")
	}
	// Failure must not report successful revocation or change live status.
	e.host.DB.FailCommit()
	decode(t, e.request(t, e.machine, "POST", e.metadata.RevocationEndpoint, url.Values{"token": {tok.Access}}, oidchost.ClientID, oidchost.ClientSecret), nil, 503)
	if !e.introspect(t, tok.Access).Active {
		t.Fatal("failed commit mutated state")
	}
	decode(t, e.request(t, e.machine, "POST", e.metadata.RevocationEndpoint, url.Values{"token": {tok.Access}}, oidchost.ClientID, oidchost.ClientSecret), nil, 200)
	if got := e.introspect(t, tok.Access); got.Active || got.Subject != "" {
		t.Fatal("revocation disclosure", got)
	}
	e.userinfo(t, tok.Access, 401)
	decode(t, e.request(t, e.machine, "POST", e.metadata.RevocationEndpoint, url.Values{"token": {"unknown"}}, oidchost.ClientID, oidchost.ClientSecret), nil, 200)
	// New session/token checks logout rollback and commit through real HTTP.
	code, pv = e.code(t)
	tok = e.exchange(t, code, pv)
	res = e.logout(t, tok.ID, "https://evil.example/")
	if res.Header.Get("Location") != "" {
		t.Fatal("open redirect")
	}
	decode(t, res, nil, 400)
	e.host.DB.FailCommit()
	res = e.logout(t, tok.ID, oidchost.PostLogoutURI)
	if res.Header.Get("Location") != "" {
		t.Fatal("redirect before commit")
	}
	decode(t, res, nil, 503)
	e.userinfo(t, tok.Access, 200)
	res = e.logout(t, tok.ID, oidchost.PostLogoutURI)
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil || location.Query().Get("state") != " logout & state " {
		t.Fatal("logout state", err)
	}
	decode(t, res, nil, 303)
	if e.introspect(t, tok.Access).Active {
		t.Fatal("logout token active")
	}
	e.userinfo(t, tok.Access, 401)
	res = e.request(t, e.browser, "GET", e.metadata.AuthorizationEndpoint, nil, "", "")
	decode(t, res, nil, 401)
}

func TestTokenTransactionRollbackAndConcurrentReplay(t *testing.T) {
	e := start(t)
	code, pv := e.code(t)
	e.host.DB.FailCommit()
	decode(t, e.request(t, e.machine, "POST", e.metadata.TokenEndpoint, tokenForm(code, pv), oidchost.ClientID, oidchost.ClientSecret), nil, 503)
	// Failed issuance leaves the code redeemable, and concurrent redemption has
	// exactly one winner. Requests use actual TCP/TLS and the shared memory DB.
	statuses := make(chan int, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("POST", e.metadata.TokenEndpoint, strings.NewReader(tokenForm(code, pv).Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(oidchost.ClientID, oidchost.ClientSecret)
			res, err := e.machine.Do(req)
			if err != nil {
				statuses <- 0
				return
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			statuses <- res.StatusCode
		}()
	}
	wg.Wait()
	close(statuses)
	counts := map[int]int{}
	for s := range statuses {
		counts[s]++
	}
	if counts[200] != 1 || counts[400] != 1 {
		t.Fatal("non-atomic code consumption", counts)
	}
}
