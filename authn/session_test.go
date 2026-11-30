package authn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
)

type fakeSessionStore struct {
	session Session
	err     error
}

func (s fakeSessionStore) GetSession(context.Context, string) (Session, error) {
	return s.session, s.err
}

func TestSessionAuthenticatorRejectsNilStore(t *testing.T) {
	if _, err := NewSessionAuthenticator(nil); err == nil {
		t.Fatal("expected constructor error")
	}
}

func TestSessionAuthenticator(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1", Attributes: map[string]any{"role": "admin"}}
	tests := []struct {
		name        string
		credentials []Credential
		store       fakeSessionStore
		wantStatus  AuthStatus
		wantErr     error
	}{
		{name: "not applicable", wantStatus: AuthNotApplicable},
		{name: "duplicate", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}, {Kind: CredentialSession, Value: "s1"}}, wantStatus: AuthRejected, wantErr: ErrCredentialConflict},
		{name: "empty", credentials: []Credential{{Kind: CredentialSession}}, wantStatus: AuthRejected, wantErr: ErrInvalidCredentials},
		{name: "unknown", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{err: ErrSessionNotFound}, wantStatus: AuthRejected, wantErr: ErrInvalidCredentials},
		{name: "store error", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{err: errors.New("down")}, wantStatus: AuthRejected, wantErr: ErrAuthenticationUnavailable},
		{name: "revoked", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{session: Session{ID: "s1", Principal: principal, Evidence: []AuthenticationEvidence{{Method: MethodSession, Assurance: 2, AuthenticatedAt: now}}, ExpiresAt: now.Add(time.Hour), Revoked: true}}, wantStatus: AuthRejected, wantErr: ErrInvalidCredentials},
		{name: "expired", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{session: Session{ID: "s1", Principal: principal, Evidence: []AuthenticationEvidence{{Method: MethodSession, Assurance: 2, AuthenticatedAt: now}}, ExpiresAt: now}}, wantStatus: AuthRejected, wantErr: ErrExpiredCredentials},
		{name: "success", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{session: Session{ID: "s1", Principal: principal, Evidence: []AuthenticationEvidence{{Method: MethodSession, Assurance: 2, AuthenticatedAt: now}}, ExpiresAt: now.Add(time.Hour)}}, wantStatus: AuthAuthenticated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authenticator, err := NewSessionAuthenticator(tt.store, WithSessionClock(func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			result := authenticator.Authenticate(context.Background(), AuthRequest{Credentials: tt.credentials})
			if result.Status != tt.wantStatus {
				t.Fatalf("status = %v, want %v; result=%#v", result.Status, tt.wantStatus, result)
			}
			if tt.wantErr != nil && !errors.Is(result.Err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", result.Err, tt.wantErr)
			}
			if tt.wantStatus == AuthAuthenticated {
				if result.SecurityContext.Credential.Evidence[0].Method != MethodSession || result.SecurityContext.Principal.ID != "u1" || result.SecurityContext.EffectiveAssurance() != 2 {
					t.Fatalf("result = %#v", result)
				}
				result.SecurityContext.Principal.Attributes["role"] = "changed"
				if principal.Attributes["role"] != "admin" {
					t.Fatal("principal attributes were not cloned")
				}
			}
		})
	}
}

type lifecycleSessionStore struct {
	fakeSessionStore
	policy  lifetime.ResolvedPolicy
	version int64
	active  int
}

func (s *lifecycleSessionStore) ResolveSessionPolicy(context.Context, Session) (lifetime.ResolvedPolicy, error) {
	return s.policy, nil
}
func (s *lifecycleSessionStore) CurrentAuthVersion(context.Context, Principal) (int64, error) {
	return s.version, nil
}
func (s *lifecycleSessionStore) CountActiveSessions(context.Context, Principal, string, string) (int, error) {
	return s.active, nil
}

func TestSessionAuthenticatorLifecycle(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	base := Session{ID: "s1", Principal: Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"}, TenantID: "t1", CreatedAt: now.Add(-time.Hour), LastSeenAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), AuthVersion: 2}
	tests := []struct {
		name       string
		mutate     func(*lifecycleSessionStore)
		wantErr    error
		wantEffect SessionEffectType
		wantCount  int
	}{
		{name: "success and touch", mutate: func(store *lifecycleSessionStore) {
			store.policy = lifetime.ResolvedPolicy{SessionIdleTTL: 5 * time.Minute, SlidingExpiration: true}
			store.version = 2
		}, wantEffect: SessionEffectTouch},
		{name: "idle expired", mutate: func(store *lifecycleSessionStore) {
			store.policy = lifetime.ResolvedPolicy{SessionIdleTTL: 30 * time.Second}
			store.version = 2
		}, wantErr: ErrIdleExpired},
		{name: "recent authentication required", mutate: func(store *lifecycleSessionStore) {
			store.policy = lifetime.ResolvedPolicy{RequireRecentAuth: 5 * time.Minute}
			store.session.AuthenticatedAt = now.Add(-10 * time.Minute)
			store.version = 2
		}, wantErr: ErrStepUpRequired},
		{name: "stale version", mutate: func(store *lifecycleSessionStore) { store.version = 3 }, wantErr: ErrStaleAuthVersion},
		{name: "session limit", mutate: func(store *lifecycleSessionStore) {
			store.policy = lifetime.ResolvedPolicy{MaxActiveSessions: 2}
			store.version = 2
			store.active = 4
		}, wantErr: ErrSessionLimitExceeded, wantEffect: SessionEffectRevokeExcess, wantCount: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &lifecycleSessionStore{fakeSessionStore: fakeSessionStore{session: base}}
			tt.mutate(store)
			authenticator, err := NewSessionAuthenticator(store, WithSessionClock(func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			result := authenticator.Authenticate(context.Background(), AuthRequest{Credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}})
			if tt.wantErr != nil && !errors.Is(result.Err, tt.wantErr) {
				t.Fatalf("result = %#v", result)
			}
			if tt.wantErr == nil && result.Status != AuthAuthenticated {
				t.Fatalf("result = %#v", result)
			}
			if tt.wantEffect != "" {
				if len(result.SecurityContext.SessionEffects) != 1 || result.SecurityContext.SessionEffects[0].Type != tt.wantEffect || result.SecurityContext.SessionEffects[0].Count != tt.wantCount {
					t.Fatalf("effects = %#v", result.SecurityContext.SessionEffects)
				}
			}
		})
	}
}

func TestSessionAuthenticatorTenantBoundaryViaManager(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	authenticator, err := NewSessionAuthenticator(fakeSessionStore{session: Session{
		ID: "s1", Principal: Principal{Type: PrincipalUser, ID: "u1", TenantID: "t2"}, ExpiresAt: now.Add(time.Hour),
	}}, WithSessionClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ModeFirst, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	result := manager.Authenticate(context.Background(), AuthRequest{TenantID: "t1", Credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}})
	if !errors.Is(result.Err, ErrTenantBoundary) {
		t.Fatalf("result = %#v", result)
	}
}

func TestEvaluateSessionTouchInterval(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	base := Session{
		ID:         "s1",
		Principal:  Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1"},
		TenantID:   "t1",
		CreatedAt:  now.Add(-time.Hour),
		LastSeenAt: now.Add(-30 * time.Second),
		ExpiresAt:  now.Add(time.Hour),
	}

	t.Run("within touch interval omits touch effect", func(t *testing.T) {
		sec, err := EvaluateSession(SessionEvaluationInput{
			Session: base,
			Policy:  lifetime.ResolvedPolicy{SessionIdleTTL: 5 * time.Minute, TouchInterval: time.Minute, SlidingExpiration: true},
			Now:     now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(sec.SessionEffects) != 0 {
			t.Fatalf("expected no session effects within throttle window, got %#v", sec.SessionEffects)
		}
	})

	t.Run("at or past touch interval emits touch effect", func(t *testing.T) {
		for _, elapsed := range []time.Duration{time.Minute, 2 * time.Minute} {
			s := base
			s.LastSeenAt = now.Add(-elapsed)
			sec, err := EvaluateSession(SessionEvaluationInput{
				Session: s,
				Policy:  lifetime.ResolvedPolicy{SessionIdleTTL: 5 * time.Minute, TouchInterval: time.Minute, SlidingExpiration: true},
				Now:     now,
			})
			if err != nil {
				t.Fatalf("elapsed=%v err=%v", elapsed, err)
			}
			if len(sec.SessionEffects) != 1 || sec.SessionEffects[0].Type != SessionEffectTouch {
				t.Fatalf("elapsed=%v effects=%#v", elapsed, sec.SessionEffects)
			}
		}
	})

	t.Run("idle expired still returns ErrIdleExpired", func(t *testing.T) {
		s := base
		s.LastSeenAt = now.Add(-5 * time.Minute)
		_, err := EvaluateSession(SessionEvaluationInput{
			Session: s,
			Policy:  lifetime.ResolvedPolicy{SessionIdleTTL: 5 * time.Minute, TouchInterval: time.Minute, SlidingExpiration: true},
			Now:     now,
		})
		if !errors.Is(err, ErrIdleExpired) {
			t.Fatalf("got err=%v, want ErrIdleExpired", err)
		}
	})

	t.Run("rejects invalid touch interval", func(t *testing.T) {
		for _, invalid := range []lifetime.ResolvedPolicy{
			{SessionIdleTTL: 5 * time.Minute, TouchInterval: -time.Second, SlidingExpiration: true},
			{SessionIdleTTL: 5 * time.Minute, TouchInterval: 5 * time.Minute, SlidingExpiration: true},
			{SessionIdleTTL: 5 * time.Minute, TouchInterval: 6 * time.Minute, SlidingExpiration: true},
		} {
			if _, err := EvaluateSession(SessionEvaluationInput{Session: base, Policy: invalid, Now: now}); !errors.Is(err, ErrInvalidLifetimeDecision) {
				t.Fatalf("policy=%#v got err=%v, want ErrInvalidLifetimeDecision", invalid, err)
			}
		}
	})
}
