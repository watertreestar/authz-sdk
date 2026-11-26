// Package refresh models opaque, one-time rotating refresh-token families.
// The host must atomically persist returned State values using State.Version.
package refresh

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/credential/apikey"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const tokenPrefix = "rt"

var (
	ErrInvalidRequest    = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassInvalidArgument, "invalid refresh-token request")
	ErrInvalidToken      = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassUnauthenticated, "invalid refresh token")
	ErrKeyUnavailable    = sdkerr.New(sdkerr.CodeTokenUnavailable, sdkerr.ClassUnavailable, "refresh digest key unavailable")
	ErrFamilyNotFound    = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassNotFound, "refresh-token family not found")
	ErrRefreshNotAllowed = sdkerr.New(sdkerr.CodeTokenInvalid, sdkerr.ClassPermissionDenied, "refresh token is not allowed")
)

type FamilyStatus string

const (
	FamilyActive  FamilyStatus = "active"
	FamilyRevoked FamilyStatus = "revoked"
)

type TokenStatus string

const (
	TokenCurrent  TokenStatus = "current"
	TokenConsumed TokenStatus = "consumed"
)

type Token struct {
	ID         string      `json:"id"`
	KeyID      string      `json:"key_id"`
	Digest     string      `json:"digest"`
	Status     TokenStatus `json:"status"`
	IssuedAt   time.Time   `json:"issued_at"`
	ConsumedAt time.Time   `json:"consumed_at,omitempty"`
}

type Family struct {
	// LoginBinding is immutable strict-mode ownership metadata; nil is legacy.
	LoginBinding            *loginstate.Binding   `json:"login_binding,omitempty"`
	ID                      string                `json:"id"`
	ClientID                string                `json:"client_id,omitempty"`
	Subject                 credential.SubjectRef `json:"subject"`
	Audience                []string              `json:"audience"`
	Scopes                  []string              `json:"scopes,omitempty"`
	Status                  FamilyStatus          `json:"status"`
	Version                 uint64                `json:"version"`
	CreatedAt               time.Time             `json:"created_at"`
	UpdatedAt               time.Time             `json:"updated_at"`
	AuthenticatedAt         time.Time             `json:"authenticated_at,omitempty"`
	AuthenticationMethods   []string              `json:"authentication_methods,omitempty"`
	AuthenticationAssurance int                   `json:"authentication_assurance,omitempty"`
	ExpiresAt               time.Time             `json:"expires_at"`
	Tokens                  []Token               `json:"tokens"`
}

type State struct {
	Version  uint64   `json:"version"`
	Families []Family `json:"families,omitempty"`
}

func (s State) Clone() State {
	out := s
	out.Families = make([]Family, len(s.Families))
	for index, family := range s.Families {
		out.Families[index] = family
		if family.LoginBinding != nil {
			b := *family.LoginBinding
			out.Families[index].LoginBinding = &b
		}
		out.Families[index].Audience = append([]string(nil), family.Audience...)
		out.Families[index].Scopes = append([]string(nil), family.Scopes...)
		out.Families[index].AuthenticationMethods = append([]string(nil), family.AuthenticationMethods...)
		out.Families[index].Tokens = append([]Token(nil), family.Tokens...)
	}
	return out
}

type EventType string

const (
	EventIssued        EventType = "refresh_family_issued"
	EventRotated       EventType = "refresh_token_rotated"
	EventReuseDetected EventType = "refresh_token_reuse_detected"
	EventRevoked       EventType = "refresh_family_revoked"
)

type Event struct {
	Type         EventType             `json:"type"`
	FamilyID     string                `json:"family_id"`
	TokenID      string                `json:"token_id,omitempty"`
	Subject      credential.SubjectRef `json:"subject"`
	Actor        string                `json:"actor,omitempty"`
	At           time.Time             `json:"at"`
	StateVersion uint64                `json:"state_version"`
}

type Outcome string

const (
	OutcomeIssued        Outcome = "issued"
	OutcomeRotated       Outcome = "rotated"
	OutcomeReuseDetected Outcome = "reuse_detected"
	OutcomeRevoked       Outcome = "revoked"
)

type Transition struct {
	State     State
	Events    []Event
	Outcome   Outcome
	Plaintext string
}

type IssueRequest struct {
	// LoginBinding is a trusted template with empty FamilyID. Issue fills the
	// generated ID and validates ownership; never bind an existing family later.
	LoginBinding            *loginstate.Binding
	Subject                 credential.SubjectRef
	ClientID                string
	Audience                []string
	Scopes                  []string
	TTL                     time.Duration
	Actor                   string
	DelegationID            string
	AuthenticatedAt         time.Time
	AuthenticationMethods   []string
	AuthenticationAssurance int
}

type Config struct {
	Keys                 apikey.DigestKeyProvider
	MaxFamilyTTL         time.Duration
	Clock                func() time.Time
	Random               io.Reader
	AllowServiceSubjects bool
}

type Machine struct{ config Config }

func NewMachine(config Config) (*Machine, error) {
	if config.Keys == nil || config.MaxFamilyTTL <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	return &Machine{config: config}, nil
}

func (m *Machine) Issue(ctx context.Context, state State, request IssueRequest) (Transition, error) {
	if request.Subject.Type == credential.SubjectService && !m.config.AllowServiceSubjects {
		return Transition{State: state}, ErrRefreshNotAllowed
	}
	if request.DelegationID != "" {
		return Transition{State: state}, ErrRefreshNotAllowed
	}
	if err := validateIssueRequest(request, m.config.MaxFamilyTTL); err != nil {
		return Transition{State: state}, err
	}
	if request.LoginBinding != nil {
		b := *request.LoginBinding
		if b.FamilyID != "" {
			return Transition{State: state}, ErrInvalidRequest
		}
		b.FamilyID = "pending"
		if b.Validate() != nil || request.Subject.Type != credential.SubjectUser || b.SubjectID != request.Subject.ID || b.TenantID != request.Subject.TenantID || b.ClientID != request.ClientID {
			return Transition{State: state}, ErrInvalidRequest
		}
	}
	now := m.config.Clock().UTC()
	key, err := m.config.Keys.ActiveDigestKey(ctx)
	if err := validateKey(key, err); err != nil {
		return Transition{State: state}, err
	}
	familyID, err := randomPart(m.config.Random, 12)
	if err != nil {
		return Transition{State: state}, err
	}
	if familyIndex(state, familyID) >= 0 {
		return Transition{State: state}, fmt.Errorf("%w: generated duplicate family id", ErrInvalidRequest)
	}
	token, plaintext, err := newToken(m.config.Random, familyID, key, now)
	if err != nil {
		return Transition{State: state}, err
	}
	family := Family{
		ID: familyID, ClientID: strings.TrimSpace(request.ClientID), Subject: request.Subject, Audience: append([]string(nil), request.Audience...), Scopes: append([]string(nil), request.Scopes...),
		Status: FamilyActive, Version: 1, CreatedAt: now, UpdatedAt: now, AuthenticatedAt: request.AuthenticatedAt, AuthenticationMethods: append([]string(nil), request.AuthenticationMethods...), AuthenticationAssurance: request.AuthenticationAssurance, ExpiresAt: now.Add(request.TTL), Tokens: []Token{token},
	}
	if request.LoginBinding != nil {
		b := *request.LoginBinding
		b.FamilyID = familyID
		family.LoginBinding = &b
	}
	if family.AuthenticatedAt.IsZero() {
		family.AuthenticatedAt = now
	}
	out := state.Clone()
	out.Version++
	out.Families = append(out.Families, family)
	event := newEvent(EventIssued, family, token.ID, request.Actor, now, out.Version)
	return Transition{State: out, Events: []Event{event}, Outcome: OutcomeIssued, Plaintext: plaintext}, nil
}

// IssueWithPolicy applies the resolved refresh policy before executing the
// same pure state transition. It does not persist the returned state.
func (m *Machine) IssueWithPolicy(ctx context.Context, state State, request IssueRequest, policy lifetime.ResolvedPolicy) (Transition, error) {
	if !policy.AllowRefresh || policy.RefreshTokenTTL <= 0 {
		return Transition{State: state}, ErrRefreshNotAllowed
	}
	if request.TTL <= 0 || request.TTL > policy.RefreshTokenTTL {
		return Transition{State: state}, ErrRefreshNotAllowed
	}
	return m.Issue(ctx, state, request)
}

func (m *Machine) Rotate(ctx context.Context, state State, raw, actor string) (Transition, error) {
	return m.rotate(ctx, state, raw, "", actor, false, nil)
}

// RotateForClient enforces OAuth client binding before returning a rotated
// refresh token. Bound families cannot be rotated through another client.
func (m *Machine) RotateForClient(ctx context.Context, state State, raw, clientID, actor string) (Transition, error) {
	return m.rotate(ctx, state, raw, strings.TrimSpace(clientID), actor, true, nil)
}

// RotateForLogin is reserved for trusted lifecycle orchestration after online
// session/account checks. Legacy Rotate/OAuth entry points reject bound families.
func (m *Machine) RotateForLogin(ctx context.Context, state State, raw string, binding loginstate.Binding, actor string) (Transition, error) {
	if binding.Validate() != nil {
		return Transition{State: state}, ErrInvalidRequest
	}
	return m.rotate(ctx, state, raw, binding.ClientID, actor, true, &binding)
}

func (m *Machine) rotate(ctx context.Context, state State, raw, clientID, actor string, enforceClient bool, binding *loginstate.Binding) (Transition, error) {
	familyID, tokenID, err := parse(raw)
	if err != nil {
		return Transition{State: state}, err
	}
	familyAt := familyIndex(state, familyID)
	if familyAt < 0 {
		return Transition{State: state}, ErrInvalidToken
	}
	family := state.Families[familyAt]
	if family.LoginBinding != nil {
		if binding == nil || family.LoginBinding.Match(*binding) != nil || binding.FamilyID != family.ID || binding.SubjectID != family.Subject.ID || binding.TenantID != family.Subject.TenantID || binding.ClientID != family.ClientID {
			return Transition{State: state}, ErrInvalidToken
		}
	} else if binding != nil {
		return Transition{State: state}, ErrInvalidToken
	}
	if enforceClient && (clientID == "" || family.ClientID == "" || family.ClientID != clientID) {
		return Transition{State: state}, ErrInvalidToken
	}
	now := m.config.Clock().UTC()
	if family.Status != FamilyActive || !now.Before(family.ExpiresAt) {
		return Transition{State: state}, ErrInvalidToken
	}
	tokenAt := tokenIndex(family, tokenID)
	if tokenAt < 0 {
		return Transition{State: state}, ErrInvalidToken
	}
	if err := m.verify(ctx, raw, family.Tokens[tokenAt]); err != nil {
		return Transition{State: state}, err
	}
	if family.Tokens[tokenAt].Status == TokenConsumed {
		out := state.Clone()
		out.Version++
		out.Families[familyAt].Status = FamilyRevoked
		out.Families[familyAt].UpdatedAt = now
		out.Families[familyAt].Version++
		event := newEvent(EventReuseDetected, out.Families[familyAt], tokenID, actor, now, out.Version)
		return Transition{State: out, Events: []Event{event}, Outcome: OutcomeReuseDetected}, nil
	}
	if family.Tokens[tokenAt].Status != TokenCurrent {
		return Transition{State: state}, ErrInvalidToken
	}
	key, err := m.config.Keys.ActiveDigestKey(ctx)
	if err := validateKey(key, err); err != nil {
		return Transition{State: state}, err
	}
	replacement, plaintext, err := newToken(m.config.Random, familyID, key, now)
	if err != nil {
		return Transition{State: state}, err
	}
	if tokenIndex(family, replacement.ID) >= 0 {
		return Transition{State: state}, fmt.Errorf("%w: generated duplicate token id", ErrInvalidRequest)
	}
	out := state.Clone()
	out.Version++
	out.Families[familyAt].Tokens[tokenAt].Status = TokenConsumed
	out.Families[familyAt].Tokens[tokenAt].ConsumedAt = now
	out.Families[familyAt].Tokens = append(out.Families[familyAt].Tokens, replacement)
	out.Families[familyAt].UpdatedAt = now
	out.Families[familyAt].Version++
	event := newEvent(EventRotated, out.Families[familyAt], replacement.ID, actor, now, out.Version)
	return Transition{State: out, Events: []Event{event}, Outcome: OutcomeRotated, Plaintext: plaintext}, nil
}

func (m *Machine) Revoke(state State, familyID, actor string) (Transition, error) {
	index := familyIndex(state, familyID)
	if index < 0 {
		return Transition{State: state}, ErrFamilyNotFound
	}
	if state.Families[index].Status == FamilyRevoked {
		return Transition{State: state}, ErrInvalidRequest
	}
	now := m.config.Clock().UTC()
	out := state.Clone()
	out.Version++
	out.Families[index].Status = FamilyRevoked
	out.Families[index].UpdatedAt = now
	out.Families[index].Version++
	event := newEvent(EventRevoked, out.Families[index], "", actor, now, out.Version)
	return Transition{State: out, Events: []Event{event}, Outcome: OutcomeRevoked}, nil
}

func (m *Machine) verify(ctx context.Context, raw string, token Token) error {
	expected, err := base64.RawURLEncoding.Strict().DecodeString(token.Digest)
	if err != nil || len(expected) != sha256.Size || token.KeyID == "" {
		return ErrInvalidToken
	}
	key, keyErr := m.config.Keys.DigestKeyByID(ctx, token.KeyID)
	if err := validateKey(key, keyErr); err != nil {
		return err
	}
	actual := keyedDigest(raw, key.Value)
	defer clear(actual)
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return ErrInvalidToken
	}
	return nil
}

func validateIssueRequest(request IssueRequest, maxTTL time.Duration) error {
	if request.Subject.ID == "" || (request.Subject.Type != credential.SubjectUser && request.Subject.Type != credential.SubjectService) || request.TTL <= 0 || request.TTL > maxTTL || len(request.Audience) == 0 {
		return ErrInvalidRequest
	}
	if !uniqueNonEmpty(request.Audience) || !uniqueNonEmpty(request.Scopes) {
		return ErrInvalidRequest
	}
	return nil
}

func newToken(random io.Reader, familyID string, key apikey.DigestKey, now time.Time) (Token, string, error) {
	tokenID, err := randomPart(random, 12)
	if err != nil {
		return Token{}, "", err
	}
	secret := make([]byte, 32)
	if _, err := io.ReadFull(random, secret); err != nil {
		return Token{}, "", err
	}
	defer clear(secret)
	plain := strings.Join([]string{tokenPrefix, familyID, tokenID, base64.RawURLEncoding.EncodeToString(secret)}, "_")
	digest := keyedDigest(plain, key.Value)
	defer clear(digest)
	return Token{ID: tokenID, KeyID: key.ID, Digest: base64.RawURLEncoding.EncodeToString(digest), Status: TokenCurrent, IssuedAt: now}, plain, nil
}

func parse(raw string) (familyID, tokenID string, err error) {
	const partLength = 16
	if len(raw) > 256 || strings.TrimSpace(raw) != raw || len(raw) < 3+partLength+1+partLength+1 || !strings.HasPrefix(raw, tokenPrefix+"_") {
		return "", "", ErrInvalidToken
	}
	familyStart := 3
	tokenStart := familyStart + partLength + 1
	secretStart := tokenStart + partLength + 1
	if raw[familyStart+partLength] != '_' || raw[tokenStart+partLength] != '_' {
		return "", "", ErrInvalidToken
	}
	familyID = raw[familyStart : familyStart+partLength]
	tokenID = raw[tokenStart : tokenStart+partLength]
	for _, value := range []string{familyID, tokenID} {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != 12 {
			return "", "", ErrInvalidToken
		}
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(raw[secretStart:])
	if err != nil || len(secret) != 32 {
		return "", "", ErrInvalidToken
	}
	clear(secret)
	return familyID, tokenID, nil
}

func validateKey(key apikey.DigestKey, err error) error {
	if err != nil || key.ID == "" || len(key.Value) < 32 {
		return ErrKeyUnavailable
	}
	return nil
}

func keyedDigest(raw string, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(raw))
	return mac.Sum(nil)
}

func randomPart(reader io.Reader, size int) (string, error) {
	value := make([]byte, size)
	if _, err := io.ReadFull(reader, value); err != nil {
		return "", fmt.Errorf("generate refresh-token value: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func familyIndex(state State, id string) int {
	for index := range state.Families {
		if state.Families[index].ID == id {
			return index
		}
	}
	return -1
}

func tokenIndex(family Family, id string) int {
	for index := range family.Tokens {
		if family.Tokens[index].ID == id {
			return index
		}
	}
	return -1
}

func uniqueNonEmpty(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return false
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func newEvent(eventType EventType, family Family, tokenID, actor string, at time.Time, stateVersion uint64) Event {
	return Event{Type: eventType, FamilyID: family.ID, TokenID: tokenID, Subject: family.Subject, Actor: actor, At: at, StateVersion: stateVersion}
}
