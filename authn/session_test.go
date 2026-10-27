package authn

import (
	"context"
	"errors"
	"testing"
	"time"

	"authz-sdk/authn/lifetime"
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
	principal := Principal{Type: PrincipalUser, ID: "u1", TenantID: "t1", Attributes: map[string]any{"role": "admin"}, Assurance: 2}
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
		{name: "revoked", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{session: Session{ID: "s1", Principal: principal, ExpiresAt: now.Add(time.Hour), Revoked: true}}, wantStatus: AuthRejected, wantErr: ErrInvalidCredentials},
		{name: "expired", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{session: Session{ID: "s1", Principal: principal, ExpiresAt: now}}, wantStatus: AuthRejected, wantErr: ErrExpiredCredentials},
		{name: "success", credentials: []Credential{{Kind: CredentialSession, Value: "s1"}}, store: fakeSessionStore{session: Session{ID: "s1", Principal: principal, ExpiresAt: now.Add(time.Hour)}}, wantStatus: AuthAuthenticated},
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
				if result.Method != MethodSession || result.Principal.ID != "u1" || result.Assurance != 2 {
					t.Fatalf("result = %#v", result)
				}
				result.Principal.Attributes["role"] = "changed"
				if principal.Attributes["role"] != "admin" {
					t.Fatal("principal attributes were not cloned")
				}
			}
		})
	}
}

type lifecycleSessionStore struct {
	fakeSessionStore
	policy       lifetime.ResolvedPolicy
	version      int64
	active       int
	touched      bool
	revokedCount int
}

func (s *lifecycleSessionStore) ResolveSessionPolicy(context.Context, Session) (lifetime.ResolvedPolicy, error) {
	return s.policy, nil
}
func (s *lifecycleSessionStore) CurrentAuthVersion(context.Context, Principal) (int64, error) {
	return s.version, nil
}
func (s *lifecycleSessionStore) TouchSession(context.Context, string, time.Time) error {
	s.touched = true
	return nil
}
func (s *lifecycleSessionStore) CountActiveSessions(context.Context, Principal, string, string) (int, error) {
	return s.active, nil
}
func (s *lifecycleSessionStore) RevokeOldestSessions(_ context.Context, _ Principal, _, _, _ string, count int) error {
	s.revokedCount = count
	return nil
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
			if store.touched || store.revokedCount != 0 {
				t.Fatalf("session authentication executed writes: touched=%v revoked=%d", store.touched, store.revokedCount)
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
