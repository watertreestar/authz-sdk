package loginflow

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential/apikey"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/oauthflow"
)

type loginKeys struct {
	private ed25519.PrivateKey
	now     time.Time
}

func (k loginKeys) ActiveSigningKey(context.Context, string) (keyring.Key, crypto.Signer, error) {
	return k.metadata(), k.private, nil
}
func (k loginKeys) ResolveVerificationKey(context.Context, string, string, string) (keyring.Key, crypto.PublicKey, error) {
	return k.metadata(), k.private.Public(), nil
}
func (k loginKeys) metadata() keyring.Key {
	return keyring.Key{ID: "key", Issuer: "https://issuer.example", Algorithm: keyring.AlgorithmEdDSA, Status: keyring.StatusActive, NotBefore: k.now.Add(-time.Hour), SignUntil: k.now.Add(24 * time.Hour), VerifyUntil: k.now.Add(48 * time.Hour)}
}

type loginDigestKeys struct{}

func (loginDigestKeys) ActiveDigestKey(context.Context) (apikey.DigestKey, error) {
	return apikey.DigestKey{ID: "digest", Value: []byte(strings.Repeat("k", 32))}, nil
}
func (k loginDigestKeys) DigestKeyByID(ctx context.Context, _ string) (apikey.DigestKey, error) {
	return k.ActiveDigestKey(ctx)
}

type issuerFunc func(context.Context, root.TokenIssueRequest) (root.IssuedToken, error)

func (f issuerFunc) IssueToken(ctx context.Context, r root.TokenIssueRequest) (root.IssuedToken, error) {
	return f(ctx, r)
}

type commitFunc func(context.Context, Plan) (loginstate.CommitReceipt, error)

func (f commitFunc) CommitLifecycle(ctx context.Context, p Plan) (loginstate.CommitReceipt, error) {
	return f(ctx, p)
}

func fixture(t *testing.T) (LoginSnapshot, *refresh.Machine, *jose.Issuer, loginKeys, time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := loginKeys{private: key, now: now}
	issuer, err := jose.NewIssuer(jose.IssuerConfig{Issuer: keys.metadata().Issuer, Algorithm: keyring.AlgorithmEdDSA, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	machine, err := refresh.NewMachine(refresh.Config{Keys: loginDigestKeys{}, MaxFamilyTTL: 24 * time.Hour, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	scope := loginstate.Scope{Issuer: keys.metadata().Issuer, TenantID: "tenant", SubjectID: "alice"}
	snapshot := LoginSnapshot{Scope: scope, Security: loginstate.SecurityState{Scope: scope, AppID: "bank", ClientID: "ios", AccountEnabled: true, ClientEnabled: true, AppEnabled: true, UserSessionAllowed: true, AuthVersion: 1, AccountVersion: 1, ClientPolicyVersion: 1}, Policy: LoginPolicy{Lifetime: lifetime.ResolvedPolicy{SessionAbsoluteTTL: 8 * time.Hour, SessionIdleTTL: 15 * time.Minute, AccessTokenTTL: 5 * time.Minute, RefreshTokenTTL: 8 * time.Hour, AllowRefresh: true}, Rules: []AdmissionRule{{ID: "all", Limit: 1, Mode: RejectNew}}}, Proof: LoginProof{ID: "proof", Scope: scope, AppID: "bank", ClientID: "ios", PlatformClass: "ios", Version: 1, AuthVersion: 1, ExpiresAt: now.Add(time.Minute), AuthenticatedAt: now, Methods: []string{"password", "totp"}, Assurance: 2, Scopes: []string{"read"}, Audience: []string{"api"}}}
	return snapshot, machine, issuer, keys, now
}
func request(n int) LoginRequest {
	return LoginRequest{OperationID: fmt.Sprintf("op-%d", n), RequestFingerprint: strings.Repeat("a", 64), SessionID: fmt.Sprintf("session-%d", n), TokenID: fmt.Sprintf("jwt-%d", n), ActorID: "alice"}
}

// atomicLoginHost is an executable HOST contract example, not an SDK store or
// production repository. One mutex models a serializable transaction including
// absent-group guards, proof consumption, audit/outbox and operation outcomes.
// Real adapters must enforce these conditions across nodes in their database.
type atomicLoginHost struct {
	mu         sync.Mutex
	state      LoginSnapshot
	proofs     map[string]LoginProof
	events     []audit.Event
	outbox     []OutboxEvent
	operations map[string]struct {
		fingerprint string
		receipt     loginstate.CommitReceipt
	}
	now                time.Time
	failEvents         bool
	unknownAfterCommit bool
	authorities        map[string]RevocationAuthority
	oauth              oauthflow.State
	clientVersions     map[string]uint64
}

func newHost(s LoginSnapshot, now time.Time) *atomicLoginHost {
	return &atomicLoginHost{clientVersions: map[string]uint64{}, authorities: map[string]RevocationAuthority{}, state: s, proofs: map[string]LoginProof{s.Proof.ID: s.Proof}, operations: map[string]struct {
		fingerprint string
		receipt     loginstate.CommitReceipt
	}{}, now: now}
}
func (h *atomicLoginHost) load(proofID string) LoginSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.state
	s.Sessions = h.state.Sessions.Clone()
	s.Refresh = h.state.Refresh.Clone()
	s.Tokens = h.state.Tokens.Clone()
	s.SessionRoots = append([]loginstate.SessionRoot(nil), h.state.SessionRoots...)
	s.FamilyRoots = append([]loginstate.FamilyRoot(nil), h.state.FamilyRoots...)
	s.Groups = append([]AdmissionGroupState(nil), h.state.Groups...)
	s.Proof = cloneProofs([]LoginProof{h.proofs[proofID]})[0]
	return s
}
func (h *atomicLoginHost) addProof(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.state.Proof
	p.ID = id
	p.Consumed = false
	p.Version = 1
	h.proofs[id] = p
}
func (h *atomicLoginHost) CommitLifecycle(_ context.Context, p Plan) (loginstate.CommitReceipt, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := validatePairPlan(p); err != nil {
		return loginstate.CommitReceipt{}, err
	}
	digest, err := DigestPlan(p)
	if err != nil {
		return loginstate.CommitReceipt{}, err
	}
	receipt := loginstate.CommitReceipt{OperationID: p.Metadata.OperationID, PlanDigest: digest}
	// Operations are scoped and host-authored; never look up by operation ID alone.
	if p.Metadata.Scope != h.state.Scope {
		return receipt, loginstate.ErrBindingInvalid
	}
	// Revocation authorization is checked even for idempotent operation replay.
	if p.Revocation != nil {
		i := p.Revocation
		a, ok := h.authorities[i.AuthorityID]
		if !ok || validateAuthority(a, h.state.Scope, h.now) != nil || a.Actor != i.Actor {
			return receipt, loginstate.ErrBindingInvalid
		}
		for _, g := range p.Metadata.ExpectedVersions {
			if g.Kind == loginstate.RevocationAuthority && g.Version != a.Version {
				return receipt, loginstate.ErrCommitConflict
			}
		}
	}
	if previous, ok := h.operations[p.Metadata.OperationID]; ok {
		if previous.fingerprint != p.Metadata.RequestFingerprint {
			return receipt, loginstate.ErrStateInvalid
		}
		receipt = previous.receipt
		receipt.Replayed = true
		return receipt, nil
	}
	for _, g := range p.Metadata.ExpectedVersions {
		current := uint64(0)
		switch g.Kind {
		case loginstate.AccountSecurity:
			current = h.state.Security.AccountVersion
		case loginstate.ClientPolicy:
			if g.ID != ClientPolicyGuardID(h.state.Security.AppID, h.state.Security.ClientID) {
				return receipt, loginstate.ErrStateInvalid
			}
			current = h.state.Security.ClientPolicyVersion
		case loginstate.SessionAggregate:
			current = h.state.Sessions.Version
		case loginstate.FamilyAggregate:
			current = h.state.Refresh.Version
		case loginstate.TokenAggregate:
			current = h.state.Tokens.Version
		case loginstate.RevocationAuthority:
			current = h.authorities[g.ID].Version
		case loginstate.ClientRegistration:
			current = h.clientVersions[g.ID]
		case loginstate.OAuthAggregate:
			current = h.oauth.Version
		case loginstate.AuthorizationProof:
			current = h.proofs[g.ID].Version
		case loginstate.AdmissionGroup:
			for _, group := range h.state.Groups {
				if group.ID == g.ID {
					current = group.Version
				}
			}
		default:
			return receipt, loginstate.ErrStateInvalid
		}
		if current != g.Version || (current != 0) != g.Exists {
			receipt.Status = loginstate.Conflict
			return receipt, nil
		}
	}
	if p.Metadata.CreatedAt.After(h.now) {
		return receipt, loginstate.ErrStateInvalid
	}
	for _, guard := range p.Metadata.ReadGuards {
		guard.AccountEnabled = h.state.Security.AccountEnabled
		guard.ClientEnabled = h.state.Security.ClientEnabled
		guard.AppEnabled = h.state.Security.AppEnabled
		guard.CurrentAuthVersion = h.state.Security.AuthVersion
		if err := guard.Validate(h.now); err != nil {
			receipt.Status = loginstate.Rejected
			return receipt, nil
		}
	}
	if p.Changes.OAuth != nil {
		for _, old := range h.oauth.Codes {
			for _, next := range p.Changes.OAuth.Codes {
				if old.ID == next.ID && old.Status == oauthflow.CodeIssued && next.Status == oauthflow.CodeConsumed {
					if !h.now.Before(old.ExpiresAt) || old.AuthenticationVersion != h.state.Security.AuthVersion {
						return receipt, loginstate.ErrReauthenticationRequired
					}
					for _, consent := range h.oauth.Consents {
						if consent.ID == old.ConsentID && (!h.now.Before(consent.ExpiresAt) || consent.Status != oauthflow.ConsentApproved) {
							return receipt, loginstate.ErrReauthenticationRequired
						}
					}
				}
			}
		}
	}
	var proof LoginProof
	if p.Metadata.Kind == loginstate.Login && p.Changes.OAuth == nil {
		proof = p.Changes.LoginProofs[0]
		old, ok := h.proofs[proof.ID]
		if !ok || old.Consumed || !h.now.Before(old.ExpiresAt) || !proof.Consumed || proof.Version != old.Version+1 || proof.AuthVersion != h.state.Security.AuthVersion {
			receipt.Status = loginstate.Rejected
			return receipt, nil
		}
	} else if p.Revocation == nil && p.Metadata.Kind != loginstate.Login {
		b := p.Metadata.ReadGuards[0].Binding
		found := false
		for _, r := range h.state.SessionRoots {
			if r.Binding == b {
				found = true
				if r.Revoked || !h.now.Before(r.ExpiresAt) || (h.state.Policy.Lifetime.SessionIdleTTL > 0 && !h.now.Before(r.LastSeenAt.Add(h.state.Policy.Lifetime.SessionIdleTTL))) {
					receipt.Status = loginstate.Rejected
					return receipt, nil
				}
			}
		}
		if !found {
			return receipt, loginstate.ErrStateInvalid
		}
	}
	if p.Revocation != nil {
		i := p.Revocation
		a, ok := h.authorities[i.AuthorityID]
		if !ok || validateAuthority(a, h.state.Scope, h.now) != nil || a.Actor != i.Actor {
			return receipt, loginstate.ErrBindingInvalid
		}
		if change := p.Changes.AccountSecurity; change != nil {
			if change.AuthVersion != h.state.Security.AuthVersion+1 || change.Version != h.state.Security.AccountVersion+1 || change.Enabled && !h.state.Security.AccountEnabled {
				return receipt, loginstate.ErrStateInvalid
			}
		}
	}
	if p.Touch != nil {
		intent := p.Touch
		if intent.At.After(h.now) {
			return receipt, loginstate.ErrStateInvalid
		}
		oldRootFound := false
		for _, old := range h.state.SessionRoots {
			if old.Binding == intent.Binding {
				oldRootFound = true
				if old.Version != intent.ObservedSessionVersion || old.Revoked || !h.now.Before(old.ExpiresAt) || !h.now.Before(old.AbsoluteExpiresAt) {
					return receipt, loginstate.ErrSessionInactive
				}
				for _, next := range p.Changes.SessionRoots {
					if next.Binding == old.Binding && old.ValidateSuccessor(next) != nil {
						return receipt, loginstate.ErrStateInvalid
					}
				}
			}
		}
		if !oldRootFound || !reflect.DeepEqual(h.state.Refresh, p.Changes.Refresh.Clone()) || !reflect.DeepEqual(h.state.Tokens, p.Changes.Tokens.Clone()) {
			return receipt, loginstate.ErrStateInvalid
		}
	}
	// Do all validation and injected failures BEFORE publishing ANY mutation.
	if h.failEvents {
		return receipt, loginstate.ErrUnavailable
	}
	for _, e := range p.AuditEvents {
		if !e.Valid() {
			return receipt, loginstate.ErrStateInvalid
		}
	}
	next := h.state
	next.Sessions = p.Changes.Sessions.Clone()
	next.Refresh = p.Changes.Refresh.Clone()
	next.Tokens = p.Changes.Tokens.Clone()
	next.SessionRoots = append([]loginstate.SessionRoot(nil), p.Changes.SessionRoots...)
	next.FamilyRoots = append([]loginstate.FamilyRoot(nil), p.Changes.FamilyRoots...)
	next.Groups = append([]AdmissionGroupState(nil), h.state.Groups...)
	for _, group := range p.Changes.AdmissionGroups {
		found := false
		for i := range next.Groups {
			if next.Groups[i].ID == group.ID {
				next.Groups[i] = group
				found = true
			}
		}
		if !found {
			next.Groups = append(next.Groups, group)
		}
	}
	if change := p.Changes.AccountSecurity; change != nil {
		next.Security.AccountVersion = change.Version
		next.Security.AuthVersion = change.AuthVersion
		next.Security.AccountEnabled = change.Enabled
	}
	h.state = next
	if p.Changes.OAuth != nil {
		h.oauth = p.Changes.OAuth.Clone()
	}
	if p.Metadata.Kind == loginstate.Login && p.Changes.OAuth == nil {
		h.proofs[proof.ID] = cloneProofs([]LoginProof{proof})[0]
	}
	h.events = append(h.events, audit.Clone(p.AuditEvents)...)
	h.outbox = append(h.outbox, p.OutboxEvents...)
	receipt.Status = loginstate.Committed
	receipt.CommittedAt = h.now
	h.operations[p.Metadata.OperationID] = struct {
		fingerprint string
		receipt     loginstate.CommitReceipt
	}{p.Metadata.RequestFingerprint, receipt}
	if h.unknownAfterCommit {
		return loginstate.CommitReceipt{}, loginstate.ErrCommitUnknown
	}
	return receipt, nil
}
func (h *atomicLoginHost) LookupOperation(_ context.Context, q loginstate.OperationLookup) (loginstate.CommitReceipt, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if q.Validate() != nil || q.Scope != h.state.Scope {
		return loginstate.CommitReceipt{}, loginstate.ErrStateInvalid
	}
	op, ok := h.operations[q.OperationID]
	if !ok {
		return loginstate.CommitReceipt{}, loginstate.ErrCommitUnknown
	}
	if op.fingerprint != q.RequestFingerprint {
		return loginstate.CommitReceipt{}, loginstate.ErrStateInvalid
	}
	receipt := op.receipt
	receipt.Replayed = true
	return receipt, nil
}

func prepared(t *testing.T, s LoginSnapshot, r LoginRequest, m *refresh.Machine, issuer root.TokenIssuer, now time.Time) *FinalizedLogin {
	t.Helper()
	candidate, err := PlanLogin(context.Background(), s, r, m, now)
	if err != nil {
		t.Fatal(err)
	}
	req, err := LoginTokenRequest(candidate)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.IssueToken(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	final, err := FinalizeLogin(candidate, issued)
	if err != nil {
		t.Fatal(err)
	}
	return final
}

func TestAtomicLoginRealJWTAndNoSecretsInPlan(t *testing.T) {
	s, m, issuer, keys, now := fixture(t)
	host := newHost(s, now)
	before := host.load("proof")
	final := prepared(t, before, request(1), m, issuer, now)
	if !reflect.DeepEqual(before, host.load("proof")) {
		t.Fatal("planning mutated state")
	}
	tokens, err := CommitAndPublishLogin(context.Background(), host, final)
	if err != nil || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatal(tokens, err)
	}
	state := host.load("proof")
	if !state.Proof.Consumed || len(state.SessionRoots) != 1 || len(state.FamilyRoots) != 1 || len(state.Tokens.Tokens) != 2 || len(host.events) != 2 {
		t.Fatal("incomplete atomic state")
	}
	data, err := json.Marshal(final.Plan())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), tokens.AccessToken) || strings.Contains(string(data), tokens.RefreshToken) {
		t.Fatal("plan contains bearer plaintext")
	}
	resolver := loginstate.ResolverFunc(func(_ context.Context, a loginstate.Access) (loginstate.Snapshot, error) {
		return loginstate.Snapshot{Token: loginstate.TokenRecord{Access: final.planAccessForTest(a), Kind: "access_token", Version: state.Tokens.Version}, Session: state.SessionRoots[0], Family: state.FamilyRoots[0], Security: state.Security, Policy: loginstate.Policy{SessionIdleTTL: 15 * time.Minute}}, nil
	})
	verifier, err := jose.NewVerifier(jose.VerifierConfig{Issuer: s.Scope.Issuer, AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA}, Keys: keys, MaxTokenTTL: time.Hour, RequireUserSession: true, LifecycleResolver: resolver, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.VerifyToken(context.Background(), tokens.AccessToken, "api")
	if err != nil || got.SessionID != "session-1" {
		t.Fatal(got, err)
	}
	if again, err := CommitAndPublishLogin(context.Background(), host, final); !errors.Is(err, loginstate.ErrReauthenticationRequired) || again.AccessToken != "" {
		t.Fatal("published twice")
	}
}

// Reconstruct tracking facts from committed records plus proof evidence; do not
// use the incoming claims as the authoritative record in a production resolver.
func (f *FinalizedLogin) planAccessForTest(_ loginstate.Access) loginstate.Access {
	p := f.plan
	proof := p.Changes.LoginProofs[0]
	r := p.Changes.SessionRoots[len(p.Changes.SessionRoots)-1]
	for _, token := range p.Changes.Tokens.Tokens {
		if token.Kind == "access_token" && token.SessionID == r.Binding.SessionID {
			return loginstate.Access{Profile: loginstate.UserSessionProfile, Binding: r.Binding, TokenID: token.ID, IssuedAt: token.IssuedAt, NotBefore: token.NotBefore, ExpiresAt: token.ExpiresAt, Scopes: append([]string(nil), token.Scopes...), Audience: append([]string(nil), token.Audience...), AuthenticatedAt: proof.AuthenticatedAt, Methods: append([]string(nil), proof.Methods...), Assurance: proof.Assurance}
		}
	}
	return loginstate.Access{}
}

func TestConcurrentEmptyGroupLoginSingleWinner(t *testing.T) {
	s, m, issuer, _, now := fixture(t)
	host := newHost(s, now)
	host.addProof("proof-2")
	a := prepared(t, host.load("proof"), request(1), m, issuer, now)
	b := prepared(t, host.load("proof-2"), request(2), m, issuer, now)
	winners := 0
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, f := range []*FinalizedLogin{a, b} {
		wg.Add(1)
		go func(f *FinalizedLogin) {
			defer wg.Done()
			result, err := CommitAndPublishLogin(context.Background(), host, f)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				winners++
				if result.AccessToken == "" {
					t.Error("no tokens")
				}
			} else if !errors.Is(err, loginstate.ErrCommitConflict) || result != (LoginTokens{}) {
				t.Error("conflict leaked", err)
			}
		}(f)
	}
	wg.Wait()
	if winners != 1 || len(host.state.SessionRoots) != 1 || len(host.events) != 2 {
		t.Fatal("non-atomic winner", winners)
	}
	consumed := 0
	for _, p := range host.proofs {
		if p.Consumed {
			consumed++
		}
	}
	if consumed != 1 {
		t.Fatal("loser proof consumed")
	}
	loserProof := "proof"
	if host.proofs[loserProof].Consumed {
		loserProof = "proof-2"
	}
	if _, err := PlanLogin(context.Background(), host.load(loserProof), request(3), m, now); !errors.Is(err, loginstate.ErrAdmissionDenied) {
		t.Fatal("reload allowed over limit", err)
	}
}

func TestLoginFailureNeverPublishesOrPartiallyConsumes(t *testing.T) {
	for _, scenario := range []string{"signature", "substitution", "audit", "account version", "policy version", "group insertion", "account disabled", "commit deadline", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			s, m, issuer, _, now := fixture(t)
			host := newHost(s, now)
			dep := LoginDependencies{Issuer: issuer, Refresh: m, Committer: host, Clock: func() time.Time { return now }}
			if scenario == "signature" {
				dep.Issuer = issuerFunc(func(context.Context, root.TokenIssueRequest) (root.IssuedToken, error) {
					return root.IssuedToken{}, errors.New("sign failed")
				})
			}
			if scenario == "substitution" {
				dep.Issuer = issuerFunc(func(ctx context.Context, r root.TokenIssueRequest) (root.IssuedToken, error) {
					r.Identity.SessionID = "other"
					return issuer.IssueToken(ctx, r)
				})
			}
			original := host.load("proof")
			if scenario != "signature" && scenario != "substitution" {
				dep.Committer = commitFunc(func(ctx context.Context, p Plan) (loginstate.CommitReceipt, error) {
					switch scenario {
					case "audit":
						host.failEvents = true
					case "account version":
						host.state.Security.AccountVersion++
					case "policy version":
						host.state.Security.ClientPolicyVersion++
					case "group insertion":
						host.state.Groups = []AdmissionGroupState{{ID: AdmissionGuardID("bank", "all"), Version: 1}}
					case "account disabled":
						host.state.Security.AccountEnabled = false
					case "commit deadline":
						host.now = now.Add(time.Minute)
					case "unknown":
						host.unknownAfterCommit = true
					}
					return host.CommitLifecycle(ctx, p)
				})
			}
			result, err := Login(context.Background(), original, request(1), dep)
			if err == nil || result != (LoginTokens{}) {
				t.Fatal("failure published tokens", err)
			}
			if scenario == "unknown" {
				receipt, e := host.LookupOperation(context.Background(), loginstate.OperationLookup{Scope: s.Scope, OperationID: request(1).OperationID, RequestFingerprint: request(1).RequestFingerprint})
				if e != nil || !receipt.Replayed || !host.proofs["proof"].Consumed || receipt.Status != loginstate.Committed {
					t.Fatal("unknown reconciliation failed", e)
				}
			} else if host.proofs["proof"].Consumed || len(host.state.SessionRoots) != 0 || len(host.events) != 0 || len(host.operations) != 0 {
				t.Fatal("partial commit")
			}
		})
	}
}

func TestPlanLoginTouchIntervalValidation(t *testing.T) {
	for _, bad := range []time.Duration{-time.Second, 15 * time.Minute, 20 * time.Minute} {
		s, m, _, _, now := fixture(t)
		s.Policy.Lifetime.TouchInterval = bad
		if _, err := PlanLogin(context.Background(), s, request(1), m, now); !errors.Is(err, loginstate.ErrStateInvalid) {
			t.Fatalf("TouchInterval=%v got err=%v, want ErrStateInvalid", bad, err)
		}
	}
	s, m, _, _, now := fixture(t)
	s.Policy.Lifetime.TouchInterval = 5 * time.Minute
	if _, err := PlanLogin(context.Background(), s, request(1), m, now); err != nil {
		t.Fatalf("valid TouchInterval rejected: %v", err)
	}
}
