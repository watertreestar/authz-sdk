package hostintegration_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	authz "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	authorization "github.com/watertreestar/authz-sdk/authz"
	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/contracttest"
	samlhttp "github.com/watertreestar/authz-sdk/federation/httpadapter"
	"github.com/watertreestar/authz-sdk/identity"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/middleware/httpauth"
	oauthhttp "github.com/watertreestar/authz-sdk/oauthflow/httpadapter"
	"github.com/watertreestar/authz-sdk/replay"
	"github.com/watertreestar/authz-sdk/resource"
	"github.com/watertreestar/authz-sdk/risk"
	"github.com/watertreestar/authz-sdk/rotation"
	"github.com/watertreestar/authz-sdk/snapshot"
	"github.com/watertreestar/authz-sdk/transition"
)

// This file is an executable host example. All maps below are test-only host
// infrastructure; no SDK package owns or exports them as production storage.
type twelveItemHost struct {
	mu              sync.Mutex
	now             time.Time
	replay          map[string]time.Time
	failures        map[string]int
	stateVersion    uint64
	sessions        map[string]authn.SecurityContext
	outbox          []transition.Effect[string]
	audits          []audit.Event
	receivedPlan    authorization.EnforcementPlan
	lastMetadata    httpauth.RequestMetadata
	challenge       challenge.Consumer
	identityState   identity.State
	identityMachine *identity.Machine
}

func newTwelveItemHost(t testing.TB, now time.Time) *twelveItemHost {
	t.Helper()
	host := &twelveItemHost{now: now, replay: map[string]time.Time{}, failures: map[string]int{}, sessions: map[string]authn.SecurityContext{}}
	host.identityMachine = identity.NewMachine(identity.WithClock(func() time.Time { return host.now }))
	var err error
	host.identityState, _, err = host.identityMachine.CreateAccount(identity.State{}, identity.Account{ID: "alice", TenantID: "tenant-a"}, "bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	host.challenge, err = challenge.NewReplayConsumer(host, func() time.Time { return host.now })
	if err != nil {
		t.Fatal(err)
	}
	return host
}

func (h *twelveItemHost) Reserve(_ context.Context, namespace, key string, expiresAt time.Time) (bool, error) {
	if err := replay.ValidateReservation(namespace, key, expiresAt); err != nil {
		return false, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	composite := namespace + "\x00" + key
	if current, exists := h.replay[composite]; exists && current.After(h.now) {
		return false, nil
	}
	h.replay[composite] = expiresAt
	return true, nil
}

func (h *twelveItemHost) GuardAttempt(_ context.Context, attempt risk.Attempt) (risk.AttemptResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := attempt.TenantID + "\x00" + attempt.AccountID + "\x00" + attempt.ClientIP
	switch attempt.Phase {
	case risk.AttemptSuccess:
		h.failures[key] = 0
	case risk.AttemptFailure:
		h.failures[key]++
	}
	count := h.failures[key]
	if count >= 3 {
		return risk.AttemptResult{Effect: risk.EffectDeny, Level: risk.LevelCritical, Score: 100, FailureCount: count, RetryAfter: 15 * time.Minute, Reasons: []string{"repeated_failures"}}, nil
	}
	return risk.AttemptResult{Effect: risk.EffectAllow, Level: risk.LevelLow, FailureCount: count}, nil
}

func (h *twelveItemHost) AuthorizeSecurity(_ context.Context, security authn.SecurityContext, permission string, target resource.Resource) (authorization.Decision, error) {
	if security.Principal.ID != "alice" || permission != "report.read" || target.TenantID != "tenant-a" {
		return authorization.Deny("boundary mismatch", "example"), nil
	}
	return authorization.Decision{Effect: authorization.EffectModify, Source: "example", Constraints: []authorization.Constraint{
		authorization.TenantConstraint("tenant-a"), authorization.FieldDeny("internal_note"), authorization.Limit(20),
	}, AuditEvents: []audit.Event{{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: "report.read", Outcome: audit.OutcomeSuccess, TenantID: "tenant-a", At: h.now}}}, nil
}

func (h *twelveItemHost) ApplyEnforcementPlan(_ context.Context, target resource.Resource, plan authorization.EnforcementPlan) (resource.Resource, error) {
	if err := plan.Validate(nil); err != nil || plan.TenantID != target.TenantID {
		return resource.Resource{}, authorization.ErrInvalidConstraint
	}
	h.mu.Lock()
	h.receivedPlan = plan.Clone()
	h.mu.Unlock()
	target.Attributes = map[string]any{"plan_applied": true}
	return target, nil
}

type sessionSnapshot struct {
	Version   uint64
	SessionID string
}

func (h *twelveItemHost) commitLogin(unit transition.Transition[sessionSnapshot, string], security authn.SecurityContext) error {
	if err := unit.Validate(func(state sessionSnapshot) error {
		if state.Version != unit.Metadata.StateVersion || state.SessionID == "" {
			return errors.New("invalid session state")
		}
		return nil
	}, nil); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stateVersion != unit.Metadata.ExpectedVersion {
		return errors.New("CAS conflict")
	}
	h.stateVersion = unit.Metadata.StateVersion
	h.sessions[unit.NextState.SessionID] = security.Clone()
	h.outbox = append(h.outbox, unit.Effects...)
	h.audits = append(h.audits, unit.AuditEvents...)
	return nil
}

func (h *twelveItemHost) sessionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		raw := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
		h.mu.Lock()
		security, ok := h.sessions[raw]
		h.mu.Unlock()
		if ok {
			request = request.WithContext(httpauth.WithSecurityContext(request.Context(), security))
		}
		next.ServeHTTP(writer, request)
	})
}

func (h *twelveItemHost) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux() // The host owns routes and HTTP service assembly.
	metadata := httpauth.ForwardedRequestMetadataResolver{TrustedProxies: httpauth.TrustedProxyFunc(func(address netip.Addr) bool { return address.IsLoopback() })}
	mux.HandleFunc("POST /token", func(writer http.ResponseWriter, request *http.Request) {
		decoded, err := (oauthhttp.Decoder{}).DecodeTokenRequest(request)
		if err != nil || decoded.ClientID != "admin-console" {
			http.Error(writer, "invalid request", http.StatusBadRequest)
			return
		}
		h.lastMetadata, err = metadata.ResolveRequestMetadata(request)
		if err != nil {
			http.Error(writer, "invalid metadata", http.StatusBadRequest)
			return
		}
		attempt := risk.Attempt{AttemptID: request.Header.Get("X-Attempt-ID"), Phase: risk.AttemptBegin, TenantID: "tenant-a", AccountID: "alice", ClientID: decoded.ClientID, ClientIP: h.lastMetadata.ClientIP.String(), Action: "login", At: h.now}
		admission, err := risk.Guard(request.Context(), h, attempt)
		if err != nil || admission.Effect == risk.EffectDeny {
			http.Error(writer, "denied", http.StatusTooManyRequests)
			return
		}
		challengeID := request.Header.Get("X-Challenge-ID")
		verifier := authn.ProofVerifierFunc(func(ctx context.Context, _ authn.AuthMethod, _ authn.AuthRequest, credential authn.Credential) (authn.VerifiedProof, error) {
			if credential.Value != "123456" {
				return authn.VerifiedProof{}, errors.New("invalid code")
			}
			proof, consumeErr := h.challenge.ConsumeChallenge(ctx, challenge.Ticket{Purpose: challenge.PurposeOneTimeCode, TenantID: "tenant-a", BindingID: "admin-console", ChallengeID: challengeID, ExpiresAt: h.now.Add(5 * time.Minute)})
			if consumeErr != nil {
				return authn.VerifiedProof{}, consumeErr
			}
			return authn.VerifiedProof{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "tenant-a"}, CredentialID: "totp-1", Provider: "host-totp", AppID: "admin-console", VerificationID: challengeID, AuthenticatedAt: h.now, VerifiedAt: h.now, Assurance: 2, ChallengeProof: proof}, nil
		})
		authenticator, _ := authn.NewTOTPAuthenticator(verifier, authn.WithProofClock(func() time.Time { return h.now }))
		result := authenticator.Authenticate(request.Context(), authn.AuthRequest{TenantID: "tenant-a", AppID: "admin-console", Credentials: []authn.Credential{{Kind: authn.CredentialTOTP, Value: request.Header.Get("X-One-Time-Code")}}})
		if result.Status != authn.AuthAuthenticated {
			attempt.Phase = risk.AttemptFailure
			_, _ = risk.Guard(request.Context(), h, attempt)
			http.Error(writer, "invalid credentials", http.StatusUnauthorized)
			return
		}
		attempt.Phase = risk.AttemptSuccess
		_, _ = risk.Guard(request.Context(), h, attempt)

		operationTime := h.now
		version := h.stateVersion
		event := audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategorySession, Action: "session.created", Outcome: audit.OutcomeSuccess, TenantID: "tenant-a", StateVersion: version + 1, At: operationTime}
		unit, err := transition.New(transition.Metadata{SchemaVersion: transition.SchemaVersion, OperationID: "login-attempt-1", TenantID: "tenant-a", AggregateType: "session", AggregateID: "session-1", ExpectedVersion: version, StateVersion: version + 1, CreatedAt: operationTime}, sessionSnapshot{Version: version + 1, SessionID: "access-1"}, []string{"publish_login"}, []audit.Event{event}, func(string) string { return "publish_login" })
		if err != nil || h.commitLogin(unit, result.SecurityContext) != nil {
			http.Error(writer, "commit failed", http.StatusConflict)
			return
		}
		if err := (oauthhttp.Writer{}).WriteToken(writer, oauthhttp.TokenResponse{AccessToken: "access-1", TokenType: "Bearer", ExpiresIn: 300}); err != nil {
			t.Fatal(err)
		}
	})

	reports := httpauth.RequireSecurityWithEnforcementPlan(h, "report.read", func(*http.Request) (resource.Resource, error) {
		return resource.Resource{Kind: "report", ID: "report-1", TenantID: "tenant-a"}, nil
	}, authn.StepUpRequirement{MinimumAssurance: 2, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, h)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		plan, ok := httpauth.EnforcementPlanFromContext(request.Context())
		if !ok || plan.Limit != 20 {
			http.Error(writer, "missing enforcement plan", http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"reports":[{"id":"report-1"}]}`))
	}))
	mux.Handle("GET /reports", h.sessionMiddleware(reports))
	mux.HandleFunc("GET /admin/ui", func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte("host-owned admin UI")) })
	return mux
}

func TestTwelveItemSDKHostE2E(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	host := newTwelveItemHost(t, now)

	// 1. Snapshot format migration remains independent of business/CAS version.
	legacy := snapshot.Envelope[sessionSnapshot]{SchemaVersion: 1, State: sessionSnapshot{Version: 0, SessionID: "bootstrap"}}
	current, err := snapshot.Migrate(legacy, 2, snapshot.MigratorFunc[sessionSnapshot](func(value snapshot.Envelope[sessionSnapshot], target snapshot.SchemaVersion) (snapshot.Envelope[sessionSnapshot], error) {
		value.SchemaVersion = target
		return value, nil
	}), func(value sessionSnapshot) error {
		if value.SessionID == "" {
			return errors.New("missing session id")
		}
		return nil
	})
	if err != nil || current.SchemaVersion != 2 {
		t.Fatalf("snapshot migration: %#v %v", current, err)
	}

	server := httptest.NewServer(host.handler(t))
	defer server.Close()
	client := server.Client()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"admin-console"}}
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Attempt-ID", "attempt-1")
	request.Header.Set("X-Challenge-ID", "challenge-1")
	request.Header.Set("X-One-Time-Code", "123456")
	request.Header.Set("X-Forwarded-For", "203.0.113.10")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "iam.example")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var token oauthhttp.TokenResponse
	if err := json.NewDecoder(response.Body).Decode(&token); err != nil || response.StatusCode != http.StatusOK || token.AccessToken != "access-1" {
		t.Fatalf("token response status=%d token=%#v err=%v", response.StatusCode, token, err)
	}
	if host.lastMetadata.ExternalOrigin != "https://iam.example" || host.lastMetadata.ClientIP.String() != "203.0.113.10" {
		t.Fatalf("metadata=%#v", host.lastMetadata)
	}

	// 2/5. The same one-time challenge cannot authenticate twice.
	replayRequest, _ := http.NewRequest(http.MethodPost, server.URL+"/token", strings.NewReader(form.Encode()))
	replayRequest.Header = request.Header.Clone()
	replayResponse, err := client.Do(replayRequest)
	if err != nil {
		t.Fatal(err)
	}
	replayResponse.Body.Close()
	if replayResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("challenge replay status=%d", replayResponse.StatusCode)
	}
	webAuthnProof, err := host.challenge.ConsumeChallenge(context.Background(), challenge.Ticket{Purpose: challenge.PurposeWebAuthn, TenantID: "tenant-a", BindingID: "admin-console", ChallengeID: "webauthn-1", ExpiresAt: now.Add(5 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	webAuthn, _ := authn.NewWebAuthnAuthenticator(authn.ProofVerifierFunc(func(context.Context, authn.AuthMethod, authn.AuthRequest, authn.Credential) (authn.VerifiedProof, error) {
		return authn.VerifiedProof{Principal: authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "tenant-a"}, CredentialID: "passkey-1", Provider: "host-webauthn", AppID: "admin-console", VerificationID: "webauthn-1", AuthenticatedAt: now, VerifiedAt: now, Assurance: 3, UserVerified: true, ChallengeProof: webAuthnProof}, nil
	}), authn.WithProofClock(func() time.Time { return now }))
	webAuthnResult := webAuthn.Authenticate(context.Background(), authn.AuthRequest{TenantID: "tenant-a", AppID: "admin-console", Credentials: []authn.Credential{{Kind: authn.CredentialWebAuthn, Value: "host-verified-assertion-reference"}}})
	if webAuthnResult.Status != authn.AuthAuthenticated {
		t.Fatalf("WebAuthn result=%#v", webAuthnResult)
	}

	// 3/8/9/10. The committed session reaches typed enforcement and audit/outbox.
	reportRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/reports", nil)
	reportRequest.Header.Set("Authorization", "Bearer "+token.AccessToken)
	reportResponse, err := client.Do(reportRequest)
	if err != nil {
		t.Fatal(err)
	}
	reportResponse.Body.Close()
	if reportResponse.StatusCode != http.StatusOK || host.receivedPlan.TenantID != "tenant-a" || host.receivedPlan.Limit != 20 || len(host.outbox) != 1 || len(host.audits) != 1 || host.audits[0].Validate() != nil {
		t.Fatalf("report=%d plan=%#v outbox=%d audits=%#v", reportResponse.StatusCode, host.receivedPlan, len(host.outbox), host.audits)
	}
	proof, err := transition.NewProof(host.outbox[0].Metadata, "worker-1", now.Add(time.Second), "published")
	if err != nil || transition.ValidateProof(host.outbox[0].Metadata, proof.Metadata) != nil {
		t.Fatalf("effect proof=%#v err=%v", proof, err)
	}

	// 4. SAML binding extraction and public-only JWKS response are host-routed.
	samlBody := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte("<Response/>"))}, "RelayState": {"state-1"}}.Encode()
	samlRequest := httptest.NewRequest(http.MethodPost, "/saml/acs", strings.NewReader(samlBody))
	samlRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if decoded, err := (samlhttp.Decoder{}).DecodeResponse(samlRequest); err != nil || decoded.RelayState != "state-1" {
		t.Fatalf("SAML decoded=%#v err=%v", decoded, err)
	}
	public, _, _ := ed25519.GenerateKey(nil)
	jwk, _ := jose.PublicJWK("signing-1", public)
	jwksResponse := httptest.NewRecorder()
	if err := (oauthhttp.Writer{}).WriteJWKS(jwksResponse, jose.JWKS{Keys: []jose.JWK{jwk}}, 300); err != nil || jwksResponse.Code != http.StatusOK {
		t.Fatalf("JWKS response=%#v err=%v", jwksResponse, err)
	}

	// 6. Host checks provider capabilities and returns a version-bound proof.
	capabilities := keyring.ProviderCapabilities{SchemaVersion: keyring.CapabilitySchemaVersion, ProviderID: "host-kms", ProviderVersion: "v2", Algorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Operations: []keyring.Operation{keyring.OperationGenerate, keyring.OperationActivate, keyring.OperationSign, keyring.OperationVerify}}
	if !capabilities.Supports(keyring.AlgorithmEdDSA, keyring.OperationGenerate, keyring.OperationActivate) {
		t.Fatal("provider capabilities rejected")
	}
	rotationMachine := rotation.NewMachine(rotation.WithClock(func() time.Time { return now }))
	rotationState, _, _ := rotationMachine.Schedule(rotation.State{}, rotation.Plan{ID: "rotate-1", Kind: rotation.MaterialSigningKey, ScheduledAt: now, RetainUntil: now.Add(time.Hour)}, "admin")
	_, rotationEffects, _, err := rotationMachine.Begin(rotationState, "rotate-1", "admin")
	rotationProof, proofErr := rotation.NewEffectProof(rotationEffects[0], "kms-job-1", capabilities.ProviderID, capabilities.ProviderVersion, now.Add(time.Second))
	if err != nil || proofErr != nil || rotation.ValidateEffectProof(rotationEffects[0], rotationProof) != nil {
		t.Fatalf("rotation effect=%#v proof=%#v err=%v/%v", rotationEffects, rotationProof, err, proofErr)
	}

	// 7. Repeated host-owned failures deny admission; the host atomically maps
	// that decision to the SDK account suspension transition.
	var denial risk.AttemptResult
	for index := 0; index < 3; index++ {
		denial, err = risk.Guard(context.Background(), host, risk.Attempt{AttemptID: "failure-" + string(rune('1'+index)), Phase: risk.AttemptFailure, TenantID: "tenant-a", AccountID: "alice", ClientIP: "198.51.100.2", Action: "login", At: now})
		if err != nil {
			t.Fatal(err)
		}
	}
	if denial.Effect != risk.EffectDeny || denial.RetryAfter == 0 {
		t.Fatalf("denial=%#v", denial)
	}
	riskDecision, err := risk.Evaluate(risk.Signals{TenantID: "tenant-a", AccountID: "alice", Device: risk.Device{ID: "device-1", Known: true, Trusted: true}, FailedAttempts: denial.FailureCount, CredentialLeaked: true}, risk.DefaultPolicy())
	if err != nil || riskDecision.Effect != risk.EffectDeny || riskDecision.AuditEvent(risk.Signals{TenantID: "tenant-a", AccountID: "alice"}, "risk-engine", now).Validate() != nil {
		t.Fatalf("risk decision=%#v err=%v", riskDecision, err)
	}
	host.identityState, _, err = host.identityMachine.SetAccountStatus(host.identityState, "tenant-a", "alice", identity.AccountSuspended, "risk-engine")
	account, _ := host.identityState.Account("tenant-a", "alice")
	if err != nil || account.Status != identity.AccountSuspended || account.AuthVersion != 1 {
		t.Fatalf("locked account=%#v err=%v", account, err)
	}

	// 11. UI remains an ordinary host route, not an SDK-provided handler.
	uiResponse, err := client.Get(server.URL + "/admin/ui")
	if err != nil {
		t.Fatal(err)
	}
	uiResponse.Body.Close()
	if uiResponse.StatusCode != http.StatusOK {
		t.Fatalf("host UI status=%d", uiResponse.StatusCode)
	}
}

// 12. A host can run the SDK contract suite against its own provider. This
// test remains in the example and does not turn the fake into SDK storage.
func TestTwelveItemHostReplayContract(t *testing.T) {
	contracttest.ReplayProtectorSuite{New: func(tb testing.TB) replay.Protector {
		return newTwelveItemHost(tb, time.Now())
	}}.Run(t)
}

var _ authz.SecurityAuthorizer = (*twelveItemHost)(nil)
var _ authz.EnforcementPlanApplier = (*twelveItemHost)(nil)
var _ risk.AttemptGuard = (*twelveItemHost)(nil)
var _ replay.Protector = (*twelveItemHost)(nil)
