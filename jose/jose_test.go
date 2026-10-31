package jose

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	root "authz-sdk"
	"authz-sdk/authn"
	"authz-sdk/keyring"
	"authz-sdk/sdkerr"
)

type keyProvider struct {
	metadata keyring.Key
	signer   crypto.Signer
	public   crypto.PublicKey
	err      error
}

type appGrantStatusValidatorFunc func(context.Context, Claims) error

func (f appGrantStatusValidatorFunc) ValidateToken(ctx context.Context, claims Claims) error {
	return f(ctx, claims)
}

func (appGrantStatusValidatorFunc) ValidatesAppGrantTokens() {}

func (p *keyProvider) ActiveSigningKey(context.Context, string) (keyring.Key, crypto.Signer, error) {
	return p.metadata, p.signer, p.err
}

func (p *keyProvider) ResolveVerificationKey(_ context.Context, _, keyID, algorithm string) (keyring.Key, crypto.PublicKey, error) {
	if p.err != nil || p.metadata.ID != keyID || string(p.metadata.Algorithm) != algorithm {
		return keyring.Key{}, nil, errors.New("missing")
	}
	return p.metadata, p.public, nil
}

func edProvider(t *testing.T, now time.Time) *keyProvider {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &keyProvider{
		metadata: keyring.Key{ID: "ed-1", Issuer: "https://issuer.example", Algorithm: keyring.AlgorithmEdDSA, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)},
		signer:   private,
		public:   public,
	}
}

func identity(now time.Time) root.TokenIdentity {
	actor := root.Subject{Type: root.SubjectService, ID: "gateway", TenantID: "t1"}
	return root.TokenIdentity{
		Subject: root.Subject{Type: root.SubjectUser, ID: "u1", TenantID: "t1", Attributes: map[string]string{"department": "finance"}, Actor: &actor},
		Scopes:  []string{"orders:read"}, Audience: []string{"orders"}, ExpiresAt: now.Add(10 * time.Minute), AuthenticationVersion: 7,
	}
}

func newPair(t *testing.T, provider *keyProvider, now *time.Time, issuerMax, verifierMax time.Duration, validator TokenStatusValidator) (*Issuer, *Verifier) {
	t.Helper()
	issuer, err := NewIssuer(IssuerConfig{Issuer: provider.metadata.Issuer, Algorithm: provider.metadata.Algorithm, Keys: provider, MaxTokenTTL: issuerMax, Clock: func() time.Time { return *now }, IDGenerator: func() (string, error) { return "token-1", nil }})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(VerifierConfig{Issuer: provider.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{provider.metadata.Algorithm}, Keys: provider, MaxTokenTTL: verifierMax, Clock: func() time.Time { return *now }, StatusValidator: validator})
	if err != nil {
		t.Fatal(err)
	}
	return issuer, verifier
}

func TestEdDSARoundTripAndClaims(t *testing.T) {
	now := time.Date(2026, 3, 1, 2, 3, 4, 0, time.UTC)
	provider := edProvider(t, now)
	var checked Claims
	issuer, verifier := newPair(t, provider, &now, time.Hour, time.Hour, appGrantStatusValidatorFunc(func(_ context.Context, claims Claims) error {
		checked = claims
		return nil
	}))
	input := identity(now)
	input.AppID = "pc-client"
	input.ClientID = "oauth-client"
	input.Nonce = "oidc-nonce"
	input.DelegationID = "delegation-1"
	input.AppGrantID = "app-grant-1"
	input.AuthenticatedAt = now.Add(-2 * time.Minute)
	input.AuthenticationMethods = []string{"password", "totp"}
	input.AuthenticationAssurance = 2
	issued, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: input, TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Split(issued.Value, ".")) != 3 || issued.Identity.TokenID != "token-1" || issued.Identity.Issuer != provider.metadata.Issuer {
		t.Fatalf("issued = %#v", issued)
	}
	got, err := verifier.VerifyToken(context.Background(), issued.Value, "orders")
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject.ID != "u1" || got.Subject.Actor == nil || got.Subject.Actor.ID != "gateway" || got.Subject.Attributes["department"] != "finance" || got.AuthenticationVersion != 7 ||
		got.AppID != "pc-client" || got.ClientID != "oauth-client" || got.Nonce != "oidc-nonce" || got.DelegationID != "delegation-1" || got.AppGrantID != "app-grant-1" || !got.AuthenticatedAt.Equal(input.AuthenticatedAt) ||
		got.AuthenticationAssurance != 2 || len(got.AuthenticationMethods) != 2 || got.AuthenticationMethods[1] != "totp" {
		t.Fatalf("identity = %#v", got)
	}
	if checked.TokenID != "token-1" || checked.Subject.ID != "u1" || checked.ClientID != "oauth-client" || checked.Nonce != "oidc-nonce" || checked.DelegationID != "delegation-1" || checked.AppGrantID != "app-grant-1" || checked.AuthenticationAssurance != 2 {
		t.Fatalf("status claims = %#v", checked)
	}
}

func TestLegacyTokenCanVerifyButCannotSatisfyStepUp(t *testing.T) {
	now := time.Date(2026, 3, 1, 2, 3, 4, 0, time.UTC)
	provider := edProvider(t, now)
	issuer, verifier := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	legacy := identity(now)
	legacy.AuthenticatedAt = time.Time{}
	legacy.AuthenticationMethods = nil
	legacy.AuthenticationAssurance = 0
	issued, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: legacy, TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.VerifyToken(context.Background(), issued.Value, "orders")
	if err != nil {
		t.Fatalf("legacy token verification failed: %v", err)
	}
	security := authn.SecurityContext{
		Principal: verified.Principal(),
		Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{
			{Method: authn.MethodBearer, AuthenticatedAt: verified.AuthenticatedAt, Assurance: verified.AuthenticationAssurance},
		}},
	}
	if err := authn.EvaluateStepUp(security, authn.StepUpRequirement{MinimumAssurance: 2, MaximumAge: 5 * time.Minute, RequiredMethods: []authn.AuthMethod{authn.MethodTOTP}}, now); !errors.Is(err, authn.ErrStepUpRequired) {
		t.Fatalf("step-up error = %v", err)
	}
}

func TestAppGrantTokenRequiresRuntimeStatusValidator(t *testing.T) {
	now := time.Date(2026, 10, 30, 8, 0, 0, 0, time.UTC)
	provider := edProvider(t, now)
	issuer, verifier := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	input := identity(now)
	input.AppGrantID = "grant-1"
	issued, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: input, TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrTokenRejected) {
		t.Fatalf("missing status validator err=%v", err)
	}
	generic, err := NewVerifier(VerifierConfig{Issuer: provider.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: provider, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }, StatusValidator: TokenStatusValidatorFunc(func(context.Context, Claims) error { return nil })})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generic.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrTokenRejected) {
		t.Fatalf("generic status validator err=%v", err)
	}

	unavailable, err := NewVerifier(VerifierConfig{Issuer: provider.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: provider, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }, StatusValidator: appGrantStatusValidatorFunc(func(context.Context, Claims) error {
		return sdkerr.New(sdkerr.CodeTokenUnavailable, sdkerr.ClassUnavailable, "store unavailable")
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unavailable.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrTokenStatusUnavailable) {
		t.Fatalf("unavailable status validator err=%v", err)
	}
}

func TestRS256RoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider := &keyProvider{
		metadata: keyring.Key{ID: "rsa-1", Issuer: "issuer", Algorithm: keyring.AlgorithmRS256, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)},
		signer:   private, public: &private.PublicKey,
	}
	issuer, verifier := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	issued, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyToken(context.Background(), issued.Value, "orders"); err != nil {
		t.Fatal(err)
	}
}

func TestTamperingAlgorithmsAndKeyLookup(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	provider := edProvider(t, now)
	issuer, verifier := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	issued, _ := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: 10 * time.Minute})
	parts := strings.Split(issued.Value, ".")
	tamperedPayload := parts[1]
	if tamperedPayload[len(tamperedPayload)-1] == 'A' {
		tamperedPayload = tamperedPayload[:len(tamperedPayload)-1] + "B"
	} else {
		tamperedPayload = tamperedPayload[:len(tamperedPayload)-1] + "A"
	}
	if _, err := verifier.VerifyToken(context.Background(), parts[0]+"."+tamperedPayload+"."+parts[2], "orders"); !errors.Is(err, ErrInvalidSignature) && !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("tampered = %v", err)
	}

	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"ed-1","typ":"JWT"}`))
	if _, err := verifier.VerifyToken(context.Background(), noneHeader+"."+parts[1]+"."+parts[2], "orders"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("none = %v", err)
	}
	hsHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"ed-1","typ":"JWT"}`))
	if _, err := verifier.VerifyToken(context.Background(), hsHeader+"."+parts[1]+"."+parts[2], "orders"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("hs256 = %v", err)
	}
	unknownHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"unknown","typ":"JWT"}`))
	if _, err := verifier.VerifyToken(context.Background(), unknownHeader+"."+parts[1]+"."+parts[2], "orders"); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("unknown kid = %v", err)
	}
	duplicateHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","alg":"EdDSA","kid":"ed-1","typ":"JWT"}`))
	if _, err := verifier.VerifyToken(context.Background(), duplicateHeader+"."+parts[1]+"."+parts[2], "orders"); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("duplicate = %v", err)
	}
}

func TestTimeAudienceLifetimeAndStatusValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	provider := edProvider(t, now)
	issuer, verifier := newPair(t, provider, &now, time.Hour, 15*time.Minute, nil)
	issued, _ := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: 10 * time.Minute})
	if _, err := verifier.VerifyToken(context.Background(), issued.Value, "billing"); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("audience = %v", err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := verifier.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("expired = %v", err)
	}

	now = now.Add(-11 * time.Minute)
	futureIdentity := identity(now)
	futureIdentity.NotBefore = now.Add(5 * time.Minute)
	future, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: futureIdentity, TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyToken(context.Background(), future.Value, "orders"); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("future nbf = %v", err)
	}

	longIssuer, _ := NewIssuer(IssuerConfig{Issuer: provider.metadata.Issuer, Algorithm: provider.metadata.Algorithm, Keys: provider, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }})
	longIdentity := identity(now)
	longIdentity.ExpiresAt = now.Add(30 * time.Minute)
	longToken, _ := longIssuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: longIdentity, TTL: 30 * time.Minute})
	if _, err := verifier.VerifyToken(context.Background(), longToken.Value, "orders"); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("long ttl = %v", err)
	}

	rejecting, _ := NewVerifier(VerifierConfig{Issuer: provider.metadata.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: provider, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }, StatusValidator: TokenStatusValidatorFunc(func(context.Context, Claims) error { return errors.New("revoked") })})
	if _, err := rejecting.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrTokenRejected) {
		t.Fatalf("status validator = %v", err)
	}
}

func TestWeakRSAAndInvalidIdentityRejected(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	provider := &keyProvider{metadata: keyring.Key{ID: "weak", Issuer: "issuer", Algorithm: keyring.AlgorithmRS256, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)}, signer: weak, public: &weak.PublicKey}
	issuer, _ := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: time.Minute}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("weak rsa = %v", err)
	}

	ed := edProvider(t, now)
	issuer, _ = newPair(t, ed, &now, time.Hour, time.Hour, nil)
	bad := identity(now)
	bad.Subject.TenantID = ""
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: bad, TTL: time.Minute}); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("missing tenant = %v", err)
	}
}

func TestConfigurationAndIssuanceFailures(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	provider := edProvider(t, now)
	if _, err := NewIssuer(IssuerConfig{}); err == nil {
		t.Fatal("empty issuer config accepted")
	}
	if _, err := NewIssuer(IssuerConfig{Issuer: "issuer", Keys: provider, MaxTokenTTL: time.Hour, Algorithm: keyring.Algorithm("HS256")}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("unsupported issuer algorithm = %v", err)
	}
	if _, err := NewVerifier(VerifierConfig{}); err == nil {
		t.Fatal("empty verifier config accepted")
	}
	if _, err := NewVerifier(VerifierConfig{Issuer: "issuer", Keys: provider, MaxTokenTTL: time.Hour, AllowedAlgorithms: []keyring.Algorithm{keyring.Algorithm("HS256")}}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("unsupported verifier algorithm = %v", err)
	}
	if _, err := NewVerifier(VerifierConfig{Issuer: "issuer", Keys: provider, MaxTokenTTL: time.Hour}); err == nil {
		t.Fatal("empty verifier algorithm allowlist accepted")
	}

	issuer, _ := NewIssuer(IssuerConfig{Issuer: provider.metadata.Issuer, Keys: provider, MaxTokenTTL: time.Hour, Algorithm: keyring.AlgorithmEdDSA, Clock: func() time.Time { return now }, IDGenerator: func() (string, error) { return "", errors.New("rng") }})
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: time.Minute}); err == nil {
		t.Fatal("token id generator failure ignored")
	}
	issuer, _ = NewIssuer(IssuerConfig{Issuer: provider.metadata.Issuer, Keys: provider, MaxTokenTTL: time.Hour, Algorithm: keyring.AlgorithmEdDSA, Clock: func() time.Time { return now }, IDGenerator: func() (string, error) { return "", nil }})
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: time.Minute}); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("empty jti = %v", err)
	}
	issuer, _ = NewIssuer(IssuerConfig{Issuer: provider.metadata.Issuer, Keys: provider, MaxTokenTTL: time.Hour, Algorithm: keyring.AlgorithmEdDSA, Clock: func() time.Time { return now }})
	wrongIssuer := identity(now)
	wrongIssuer.Issuer = "other"
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: wrongIssuer, TTL: time.Minute}); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("wrong issuer = %v", err)
	}
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: 0}); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("zero ttl = %v", err)
	}
	tooLong := identity(now)
	tooLong.ExpiresAt = now.Add(2 * time.Hour)
	if _, err := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: tooLong, TTL: 2 * time.Hour}); !errors.Is(err, ErrInvalidClaims) {
		t.Fatalf("long ttl = %v", err)
	}
}

func TestMalformedTokenInputs(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	provider := edProvider(t, now)
	_, verifier := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	tests := []string{
		"",
		"one.two",
		"one.two.three.four",
		"***.e30.signature",
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"ed-1","typ":"bad"}`)) + ".e30.signature",
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"","typ":"JWT"}`)) + ".e30.signature",
		strings.Repeat("x", 17*1024),
	}
	for _, raw := range tests {
		if _, err := verifier.VerifyToken(context.Background(), raw, "orders"); err == nil {
			t.Fatalf("malformed token accepted: %q", raw)
		}
	}
	var audience audienceClaim
	if err := audience.UnmarshalJSON([]byte(`"orders"`)); err != nil || len(audience) != 1 || audience[0] != "orders" {
		t.Fatalf("string audience = %#v, %v", audience, err)
	}
	if err := strictJSON([]byte(`{"outer":{"x":1,"x":2}}`), &map[string]any{}); err == nil {
		t.Fatal("nested duplicate key accepted")
	}
}

func TestKeyVerificationWindowAndTypeAreEnforced(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	provider := edProvider(t, now)
	issuer, verifier := newPair(t, provider, &now, time.Hour, time.Hour, nil)
	issued, _ := issuer.IssueToken(context.Background(), root.TokenIssueRequest{Identity: identity(now), TTL: 10 * time.Minute})
	provider.metadata.Status = keyring.StatusRevoked
	if _, err := verifier.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("revoked key = %v", err)
	}
	provider.metadata.Status = keyring.StatusActive
	provider.public = &rsa.PublicKey{}
	if _, err := verifier.VerifyToken(context.Background(), issued.Value, "orders"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong public key type = %v", err)
	}
}

func FuzzVerifier(f *testing.F) {
	now := time.Now().UTC().Truncate(time.Second)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	provider := &keyProvider{
		metadata: keyring.Key{ID: "ed-1", Issuer: "issuer", Algorithm: keyring.AlgorithmEdDSA, Status: keyring.StatusActive, NotBefore: now.Add(-time.Minute), SignUntil: now.Add(time.Hour), VerifyUntil: now.Add(2 * time.Hour)},
		signer:   private, public: public,
	}
	verifier, err := NewVerifier(VerifierConfig{Issuer: "issuer", AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: provider, MaxTokenTTL: time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		f.Fatal(err)
	}
	f.Add("not-a-token")
	f.Add("e30.e30.signature")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = verifier.VerifyToken(context.Background(), raw, "orders")
	})
}
