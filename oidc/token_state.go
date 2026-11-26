package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/logout"
)

var ErrStateConflict = errors.New("oidc token state version conflict")

type TokenKind string

const (
	AccessToken  TokenKind = "access_token"
	RefreshToken TokenKind = "refresh_token"
)

// TokenRecord stores a digest, never a bearer token. Identity fields come from
// successful issuance. This aggregate contains only finite-lived tokens.
type TokenRecord struct {
	ID, Issuer, TenantID, ClientID, AccountID, Subject, SessionID, FamilyID string
	Kind                                                                    TokenKind
	Digest                                                                  string
	Scopes, Audience                                                        []string
	IssuedAt, NotBefore, ExpiresAt                                          time.Time
	Revoked                                                                 bool
	Consumed                                                                bool // refresh rotation: inactive without revoking the whole family
}
type TokenState struct {
	Version uint64
	Tokens  []TokenRecord
}

func (s TokenState) Clone() TokenState {
	n := s
	n.Tokens = make([]TokenRecord, len(s.Tokens))
	for i, r := range s.Tokens {
		r.Scopes = append([]string(nil), r.Scopes...)
		r.Audience = append([]string(nil), r.Audience...)
		n.Tokens[i] = r
	}
	return n
}
func tokenDigest(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// TrackToken must be committed atomically with issuance/code consumption before
// plaintext is returned. Opaque tokens must have cryptographically high entropy.
func TrackToken(s TokenState, r TokenRecord, raw string) (TokenState, error) {
	subject, err := PublicSubject(r.Issuer, r.TenantID, r.AccountID)
	if err != nil || r.Subject != subject || r.ID == "" || r.ClientID == "" || raw == "" || (r.Kind != AccessToken && r.Kind != RefreshToken) || r.IssuedAt.IsZero() || r.NotBefore.Before(r.IssuedAt) || !r.ExpiresAt.After(r.NotBefore) || (r.Kind == RefreshToken && r.FamilyID == "") || r.Revoked {
		return s, ErrInvalid
	}
	r.Digest = tokenDigest(raw)
	for _, old := range s.Tokens {
		if r.FamilyID != "" && old.FamilyID == r.FamilyID && old.TenantID == r.TenantID && old.ClientID == r.ClientID {
			if old.AccountID != r.AccountID || (old.Kind == RefreshToken && old.Revoked) {
				return s, ErrInvalid
			}
		}
		if old.ID == r.ID || old.Digest == r.Digest {
			return s, ErrInvalid
		}
	}
	n := s.Clone()
	r.Scopes = append([]string(nil), r.Scopes...)
	r.Audience = append([]string(nil), r.Audience...)
	n.Tokens = append(n.Tokens, r)
	n.Version++
	return n, nil
}
func findToken(s TokenState, raw string) int {
	d := tokenDigest(raw)
	for i, r := range s.Tokens {
		if subtle.ConstantTimeCompare([]byte(r.Digest), []byte(d)) == 1 {
			return i
		}
	}
	return -1
}
func tokenActive(r TokenRecord, now time.Time) bool {
	return !r.Revoked && !r.Consumed && !now.Before(r.NotBefore) && now.Before(r.ExpiresAt)
}

// IntrospectToken enforces tenant isolation. A resource-server caller must also
// be explicitly allowed by Authorize; its ID must match an audience of the token.
func IntrospectToken(s TokenState, c Caller, raw string, now time.Time) (TokenInfo, error) {
	i := findToken(s, raw)
	if i < 0 {
		return TokenInfo{}, ErrUnknownToken
	}
	r := s.Tokens[i]
	if r.TenantID != c.TenantID || (r.ClientID != c.ClientID && (r.Kind != AccessToken || !has(r.Audience, c.ClientID))) || !tokenActive(r, now) {
		return TokenInfo{}, ErrUnknownToken
	}
	typ := "Bearer"
	if r.Kind == RefreshToken {
		typ = ""
	}
	return TokenInfo{Active: true, Scope: strings.Join(r.Scopes, " "), ClientID: r.ClientID, Subject: r.Subject, Audience: append([]string(nil), r.Audience...), Issuer: r.Issuer, TokenType: typ, ExpiresAt: r.ExpiresAt.Unix(), IssuedAt: r.IssuedAt.Unix(), NotBefore: r.NotBefore.Unix(), TokenID: r.ID}, nil
}

// RevokeToken enforces ownership. Refresh revocation invalidates all tracked
// members of the same tenant/client/family (including linked access tokens).
func RevokeToken(s TokenState, c Caller, raw string) (TokenState, error) {
	i := findToken(s, raw)
	if i < 0 {
		return s, ErrUnknownToken
	}
	r := s.Tokens[i]
	if r.TenantID != c.TenantID || r.ClientID != c.ClientID {
		return s, ErrUnknownToken
	}
	n := s.Clone()
	changed := false
	for j, t := range n.Tokens {
		if j == i || (r.Kind == RefreshToken && t.TenantID == r.TenantID && t.ClientID == r.ClientID && t.FamilyID == r.FamilyID) {
			if !t.Revoked {
				n.Tokens[j].Revoked = true
				changed = true
			}
		}
	}
	if changed {
		n.Version++
	}
	return n, nil
}

// TokenStateStore is a host CAS adapter. Commit MUST atomically compare expected
// version and persist next; return ErrStateConflict on a stale snapshot.
type TokenStateStore interface {
	LoadTokens(context.Context) (TokenState, error)
	CommitTokens(context.Context, uint64, TokenState) error
}
type TokenOperationAuthorizer interface {
	Authorize(context.Context, Caller, Operation) error
}

// StatefulBackend supplies protocol/ownership logic; host supplies auth and CAS.
// A conflict is returned for host retry, never silently treated as success.
type StatefulBackend struct {
	Store      TokenStateStore
	Authorizer TokenOperationAuthorizer
	Clock      func() time.Time
}

func (b StatefulBackend) Authorize(ctx context.Context, c Caller, op Operation) error {
	if b.Store == nil || b.Authorizer == nil || c.TenantID == "" || c.ClientID == "" {
		return ErrDenied
	}
	return b.Authorizer.Authorize(ctx, c, op)
}
func (b StatefulBackend) Introspect(ctx context.Context, c Caller, raw, hint string) (TokenInfo, error) {
	if err := b.Authorize(ctx, c, OperationIntrospect); err != nil {
		return TokenInfo{}, err
	}
	s, err := b.Store.LoadTokens(ctx)
	if err != nil {
		return TokenInfo{}, err
	}
	now := time.Now()
	if b.Clock != nil {
		now = b.Clock()
	}
	return IntrospectToken(s, c, raw, now)
}
func (b StatefulBackend) Revoke(ctx context.Context, c Caller, raw, hint string) error {
	if err := b.Authorize(ctx, c, OperationRevoke); err != nil {
		return err
	}
	s, err := b.Store.LoadTokens(ctx)
	if err != nil {
		return err
	}
	next, err := RevokeToken(s, c, raw)
	if err != nil {
		return err
	}
	if next.Version == s.Version {
		return nil
	}
	return b.Store.CommitTokens(ctx, s.Version, next)
}

// ValidateToken makes revocation effective in jose.Verifier and UserInfo. It
// fails closed for untracked or mismatched tokens. Not an AppGrant validator.
func (b StatefulBackend) ValidateToken(ctx context.Context, c jose.Claims) error {
	if b.Store == nil {
		return ErrInvalid
	}
	s, err := b.Store.LoadTokens(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	if b.Clock != nil {
		now = b.Clock()
	}
	for _, r := range s.Tokens {
		if r.Kind == AccessToken && r.ID == c.TokenID && r.Issuer == c.Issuer && r.TenantID == c.Subject.TenantID && r.AccountID == c.Subject.ID && r.ClientID == c.ClientID && r.ExpiresAt.Equal(c.ExpiresAt) && sameSet(r.Audience, c.Audience) && sameSet(r.Scopes, c.Scopes) && tokenActive(r, now) {
			return nil
		}
	}
	return ErrInvalidToken
}

// ApplyTokenLogout applies only local revoke_tokens effects. Session mutation
// and token mutation must be committed in ONE host transaction by LogoutCommitter.
func ApplyTokenLogout(s TokenState, plan logout.Result) (TokenState, error) {
	if !plan.Complete {
		return s, ErrInvalid
	}
	n := s.Clone()
	changed := false
	for _, e := range plan.Effects {
		if e.Type != logout.EffectRevokeTokens {
			continue
		}
		if e.TenantID == "" || e.AccountID == "" {
			return s, ErrInvalid
		}
		for i, r := range n.Tokens {
			if r.TenantID == e.TenantID && r.AccountID == e.AccountID && (e.SessionID == "" || r.SessionID == e.SessionID) && !r.Revoked {
				n.Tokens[i].Revoked = true
				changed = true
			}
		}
	}
	if changed {
		n.Version++
	}
	return n, nil
}
